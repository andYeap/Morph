package app.morph.patcher.engine

import app.morph.nativecore.RepackSummary
import app.morph.patcher.api.BytecodeEditor
import app.morph.patcher.api.Fingerprint
import app.morph.patcher.api.PatchExecutionContext
import app.morph.patcher.api.ResourceEditor
import app.morph.patcher.audit.SecurityAudit
import app.morph.patcher.audit.SecurityAuditReport
import app.morph.patcher.apk.TargetApkInspector
import app.morph.patcher.bundle.BundleSignatureStatus
import app.morph.patcher.bundle.CapabilityManifest
import app.morph.patcher.bundle.PatchBundleInspectionReport
import app.morph.patcher.bundle.PatchBundleInspector
import app.morph.patcher.fingerprint.DexFingerprintEngine
import app.morph.patcher.keyring.TrustedKeyEntry
import app.morph.patcher.keystore.DecryptedKeyMaterial
import app.morph.patcher.resources.IncrementalResourceEditor
import app.morph.patcher.sandbox.RestrictedPatchClassLoader
import app.morph.patcher.signing.ApkSigningService
import app.morph.patcher.signing.SecurityAuditMetadata
import app.morph.patcher.split.SplitApkMerger
import java.io.BufferedOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

data class PatchSessionRequest(
    val targetApkPath: Path,
    val bundlePath: Path,
    val outputApkPath: Path,
    val trustedKeys: List<TrustedKeyEntry>,
    val keyMaterial: DecryptedKeyMaterial,
    val explicitPins: List<String> = emptyList(),
    val allowUnsignedBundle: Boolean = false,
    val auditSidecarOutput: Path? = null,
)

data class PatchSessionResult(
    val outputApk: Path,
    val apkSha256: String,
    val signerCertificateSha256: String,
    val targetPackage: String,
    val matchedSourcePinSha256: String,
    val mergedSplitCount: Int,
    val appliedPatches: List<String>,
    val runtimeExtensionsMerged: List<String>,
    val dexChanges: PatchedDexResult,
    val resourcesModified: Boolean,
    val manifestModified: Boolean,
    val unsignedBundle: Boolean,
    val auditStatus: String,
    val auditReport: SecurityAuditReport?,
    val logs: List<String>,
    val repackSummary: RepackSummary,
    val sidecarAuditReportPath: Path?,
)

class PatchExecutionException(patchId: String, cause: Throwable) :
    RuntimeException("Patch '$patchId' failed: ${cause.message ?: cause.javaClass.simpleName}", cause)

/**
 * Orchestrates the full isolated patching lifecycle:
 * 1. Verify the `.mrp` Patch Bundle (Ed25519 and archive gate in Native Core).
 * 2. Validate the Source Certificate Pin, then merge the Split APK Bundle if needed.
 * 3. Run Patch classes inside [RestrictedPatchClassLoader].
 * 4. Strip rewritten DEX classes in Native Core, merge `.mre` classes, encode changed resources.
 * 5. Ask [SecurityAuditGate] for a verdict on the assembled candidate.
 * 6. Align (4 byte, 16 KiB for `.so`) and sign v2/v3 via [ApkSigningService].
 *
 * The output path is only written by step 6, so any earlier failure leaves no Patched APK behind.
 */
class PatcherSession(
    private val securityAuditGate: SecurityAuditGate = SecurityAudit(),
    private val splitApkMerger: SplitApkMerger = SplitApkMerger(),
    private val signingService: ApkSigningService = ApkSigningService(),
) {
    private companion object {
        val DEX_ENTRY_REGEX = Regex("""^classes\d*\.dex$""")
        const val RUNTIME_EXTENSION_SUFFIX = ".mre"
    }

    private class BundlePayload(
        val classes: Map<String, ByteArray>,
        val runtimeExtensions: List<RuntimeExtensionPayload>,
    )

    fun execute(request: PatchSessionRequest): PatchSessionResult {
        requireOutputIsNotAnInput(request)

        val workDir = Files.createTempDirectory("morph-patch-session-")
        try {
            // Verification and use must see the same bytes, so both inputs are copied into the
            // private work directory first.
            val bundlePath = importInput(request.bundlePath, workDir.resolve("bundle"), "Patch Bundle")
            val sourcePath = importInput(request.targetApkPath, workDir.resolve("source"), "Target APK")

            val bundle = PatchBundleInspector.inspect(
                bundlePath = bundlePath,
                trustedKeys = request.trustedKeys,
                allowUnsignedDev = request.allowUnsignedBundle,
            )
            val unsignedBundle = bundle.signatureStatus == BundleSignatureStatus.UNSIGNED_DEV_OVERRIDE

            fun verify(members: List<Path>) =
                verifySource(members.map(TargetApkInspector::inspect), bundle.manifest, request.explicitPins)

            val source: VerifiedSource
            val targetApk: Path
            var mergedSplitCount = 0
            if (SplitApkMerger.isSplitBundlePath(sourcePath)) {
                lateinit var verified: VerifiedSource
                val merge = splitApkMerger.merge(
                    splitBundlePath = sourcePath,
                    outputApkPath = workDir.resolve("merged-target.apk"),
                    beforeMerge = { members, _ -> verified = verify(members) },
                )
                source = verified
                targetApk = merge.mergedApkPath
                mergedSplitCount = merge.mergedSplitCount
            } else {
                source = verify(listOf(sourcePath))
                targetApk = sourcePath
            }

            val payload = readBundlePayload(bundle)
            val dexWorkspace = DexPatchWorkspace.loadFromApk(targetApk)
            val resourceEditor = IncrementalResourceEditor(targetApk)
            val logs = mutableListOf<String>()
            val appliedPatches = runPatches(
                payload.classes, bundle.manifest, source.packageName, dexWorkspace, resourceEditor, logs,
            )

            val dexChanges = dexWorkspace.buildPatchedDexEntries(payload.runtimeExtensions)
            val modifiedArsc = resourceEditor.encodeModifiedResourcesArsc()
            val modifiedManifest = resourceEditor.encodeModifiedManifest()
            val candidateApk = workDir.resolve("candidate-patched.apk")
            assembleCandidateApk(targetApk, candidateApk, dexChanges.dexEntries, modifiedArsc, modifiedManifest)

            val auditMetadata = auditOrDiscard(
                PatchedApkCandidate(
                    targetApk = targetApk,
                    candidateApk = candidateApk,
                    targetPackage = source.packageName,
                    bundle = bundle,
                    appliedPatchIds = appliedPatches,
                    runtimeExtensions = payload.runtimeExtensions,
                    dexChanges = dexChanges,
                    unsignedBundle = unsignedBundle,
                )
            )

            val signed = signingService.alignAndSignApk(
                inputApk = candidateApk,
                outputApk = request.outputApkPath,
                keyMaterial = request.keyMaterial,
                auditMetadata = auditMetadata,
                auditSidecarOutput = request.auditSidecarOutput,
            )

            return PatchSessionResult(
                outputApk = signed.outputApk,
                apkSha256 = signed.apkSha256,
                signerCertificateSha256 = signed.signerCertificateSha256,
                targetPackage = source.packageName,
                matchedSourcePinSha256 = source.matchedPinSha256,
                mergedSplitCount = mergedSplitCount,
                appliedPatches = appliedPatches,
                runtimeExtensionsMerged = payload.runtimeExtensions.map { it.entryName },
                dexChanges = dexChanges,
                resourcesModified = modifiedArsc != null,
                manifestModified = modifiedManifest != null,
                unsignedBundle = unsignedBundle,
                auditStatus = auditMetadata.status,
                auditReport = auditMetadata.report,
                logs = logs,
                repackSummary = signed.repackSummary,
                sidecarAuditReportPath = signed.sidecarAuditReportPath,
            )
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun requireOutputIsNotAnInput(request: PatchSessionRequest) {
        val inputs = listOf(request.targetApkPath, request.bundlePath).map { it.toAbsolutePath().normalize() }
        val output = request.outputApkPath.toAbsolutePath().normalize()
        val sidecar = request.auditSidecarOutput?.toAbsolutePath()?.normalize()
        require(output !in inputs) { "Output path must not overwrite an input file: $output" }
        require(sidecar == null || (sidecar !in inputs && sidecar != output)) {
            "Audit report path must not overwrite an input file or the Patched APK: $sidecar"
        }
    }

    private fun importInput(input: Path, targetDir: Path, label: String): Path {
        require(Files.isRegularFile(input)) { "$label not found: $input" }
        Files.createDirectories(targetDir)
        return Files.copy(input, targetDir.resolve(input.fileName.toString()))
    }

    private fun readBundlePayload(bundle: PatchBundleInspectionReport): BundlePayload {
        val classes = LinkedHashMap<String, ByteArray>()
        val extensions = mutableListOf<RuntimeExtensionPayload>()
        ZipFile(bundle.bundlePath.toFile()).use { zip ->
            fun read(name: String) = zip.getInputStream(zip.getEntry(name)).use { it.readBytes() }

            for (name in bundle.entries) {
                when {
                    name.endsWith(".class") ->
                        classes[name.removeSuffix(".class").replace('/', '.')] = read(name)
                    name.endsWith(RUNTIME_EXTENSION_SUFFIX) && name !in bundle.manifest.runtimeExtensions ->
                        throw SecurityException("Runtime Extension '$name' is not declared in the Capability Manifest")
                }
            }
            for (name in bundle.manifest.runtimeExtensions.distinct()) {
                // Anything else, `classes.dex` included, is desktop Patch code and must not reach the device.
                if (!name.endsWith(RUNTIME_EXTENSION_SUFFIX)) {
                    throw SecurityException("Runtime Extension '$name' must be a $RUNTIME_EXTENSION_SUFFIX entry")
                }
                extensions += RuntimeExtensionPayload(name, read(name))
            }
        }
        return BundlePayload(classes, extensions)
    }

    private fun runPatches(
        bundleClasses: Map<String, ByteArray>,
        manifest: CapabilityManifest,
        targetPackage: String,
        dexWorkspace: DexPatchWorkspace,
        resourceEditor: IncrementalResourceEditor,
        logs: MutableList<String>,
    ): List<String> {
        val loader = RestrictedPatchClassLoader(bundleClasses)
        val discovered = loader.discoverPatches().map { it.id to it }
        val declaredIds = manifest.patches.map { it.id }
        if (discovered.map { it.first }.sorted() != declaredIds.sorted()) {
            throw SecurityException(
                "Patch classes ${discovered.map { it.first }.sorted()} do not match the patches declared in the " +
                    "Capability Manifest ${declaredIds.sorted()}"
            )
        }
        val patchesById = discovered.toMap()

        val applied = mutableListOf<String>()
        DexFingerprintEngine(dexWorkspace.dexFiles, resourceEditor::resolveResourceId).use { fingerprints ->
            val context = object : PatchExecutionContext {
                override val targetPackage: String = targetPackage
                override val bytecode: BytecodeEditor = dexWorkspace
                override val resources: ResourceEditor = resourceEditor
                override fun findMatch(fingerprint: Fingerprint) = fingerprints.findMatch(fingerprint)
                override fun findAllMatches(fingerprint: Fingerprint) = fingerprints.findAllMatches(fingerprint)
                override fun log(message: String) {
                    logs += message
                }
            }
            for (descriptor in manifest.patches) {
                val patch = patchesById.getValue(descriptor.id)
                val supported = listOf(descriptor.targetPackages, patch.targetPackages)
                    .all { it.isEmpty() || targetPackage in it }
                if (!supported) continue
                try {
                    patch.apply(context)
                } catch (e: Throwable) {
                    loader.throwIfViolated()
                    throw PatchExecutionException(descriptor.id, e)
                }
                loader.throwIfViolated()
                applied += descriptor.id
            }
        }
        loader.throwIfViolated()
        require(applied.isNotEmpty()) { "Patch Bundle '${manifest.bundleId}' has no Patch for '$targetPackage'" }
        return applied
    }

    private fun auditOrDiscard(candidate: PatchedApkCandidate): SecurityAuditMetadata {
        try {
            return when (val verdict = securityAuditGate.audit(candidate)) {
                // The session owns these facts; a gate cannot misreport them.
                is SecurityAuditVerdict.Approved -> verdict.metadata.copy(
                    targetPackage = candidate.targetPackage,
                    unsignedBundle = candidate.unsignedBundle,
                )
                is SecurityAuditVerdict.Rejected -> throw SecurityAuditRejectedException(verdict.findings)
            }
        } catch (e: Throwable) {
            Files.deleteIfExists(candidate.candidateApk)
            throw e
        }
    }

    private fun assembleCandidateApk(
        sourceApk: Path,
        outputApk: Path,
        dexEntries: Map<String, ByteArray>,
        modifiedResourcesArsc: ByteArray?,
        modifiedManifest: ByteArray?,
    ) {
        ZipFile(sourceApk.toFile()).use { zipIn ->
            ZipOutputStream(BufferedOutputStream(Files.newOutputStream(outputApk))).use { zipOut ->
                val entries = zipIn.entries()
                val buf = ByteArray(64 * 1024)
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    if (DEX_ENTRY_REGEX.matches(name)) continue
                    if (modifiedResourcesArsc != null && name == "resources.arsc") continue
                    if (modifiedManifest != null && name == "AndroidManifest.xml") continue

                    val outEntry = ZipEntry(name)
                    outEntry.time = entry.time
                    if (entry.method == ZipEntry.STORED) {
                        outEntry.method = ZipEntry.STORED
                        outEntry.size = entry.size
                        outEntry.compressedSize = entry.compressedSize
                        outEntry.crc = entry.crc
                    } else {
                        outEntry.method = ZipEntry.DEFLATED
                    }
                    zipOut.putNextEntry(outEntry)
                    if (!entry.isDirectory) {
                        zipIn.getInputStream(entry).use { input ->
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                zipOut.write(buf, 0, n)
                            }
                        }
                    }
                    zipOut.closeEntry()
                }

                for ((dexName, dexBytes) in dexEntries) {
                    writeStoredEntry(zipOut, dexName, dexBytes)
                }
                if (modifiedResourcesArsc != null) {
                    writeStoredEntry(zipOut, "resources.arsc", modifiedResourcesArsc)
                }
                if (modifiedManifest != null) {
                    writeDeflatedEntry(zipOut, "AndroidManifest.xml", modifiedManifest)
                }
            }
        }
    }

    private fun writeStoredEntry(zipOut: ZipOutputStream, name: String, bytes: ByteArray) {
        val entry = ZipEntry(name).apply {
            method = ZipEntry.STORED
            size = bytes.size.toLong()
            compressedSize = bytes.size.toLong()
            crc = CRC32().apply { update(bytes) }.value
            time = 0L
        }
        zipOut.putNextEntry(entry)
        zipOut.write(bytes)
        zipOut.closeEntry()
    }

    private fun writeDeflatedEntry(zipOut: ZipOutputStream, name: String, bytes: ByteArray) {
        val entry = ZipEntry(name).apply {
            method = ZipEntry.DEFLATED
            time = 0L
        }
        zipOut.putNextEntry(entry)
        zipOut.write(bytes)
        zipOut.closeEntry()
    }
}
