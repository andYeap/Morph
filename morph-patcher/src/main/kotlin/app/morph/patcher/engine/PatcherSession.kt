package app.morph.patcher.engine

import app.morph.nativecore.RepackSummary
import app.morph.patcher.api.BytecodeEditor
import app.morph.patcher.api.Fingerprint
import app.morph.patcher.api.FingerprintMatch
import app.morph.patcher.api.PatchExecutionContext
import app.morph.patcher.api.ResourceEditor
import app.morph.patcher.apk.SourceCertificatePinMismatchException
import app.morph.patcher.apk.TargetApkInspector
import app.morph.patcher.bundle.BundleSignatureStatus
import app.morph.patcher.bundle.CapabilityManifestParser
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

data class SecurityAuditHookContext(
    val targetApkPath: Path,
    val candidatePatchedApkPath: Path,
    val targetPackage: String,
    val bundleReport: PatchBundleInspectionReport,
    val appliedPatchIds: List<String>,
    val runtimeExtensionsLoaded: List<String>,
    val unsignedBundle: Boolean,
)

/**
 * Extension point executed right before APK alignment & v2/v3 signing so Ticket #7 can attach
 * the full static `SecurityAudit` gate without altering `PatcherSession` control flow.
 */
fun interface SecurityAuditHook {
    fun audit(context: SecurityAuditHookContext): SecurityAuditMetadata

    companion object {
        val DEFAULT: SecurityAuditHook = SecurityAuditHook { ctx ->
            SecurityAuditMetadata(
                schemaVersion = 1,
                status = "PASSED",
                targetPackage = ctx.targetPackage,
                unsignedBundle = ctx.unsignedBundle,
            )
        }
    }
}

data class PatchSessionRequest(
    val targetApkPath: Path,
    val bundlePath: Path,
    val outputApkPath: Path,
    val trustedKeys: List<TrustedKeyEntry>,
    val keyMaterial: DecryptedKeyMaterial,
    val explicitPins: List<String> = emptyList(),
    val allowUnsignedBundle: Boolean = false,
    val auditSidecarOutput: Path? = null,
    val minSdkVersion: Int = ApkSigningService.DEFAULT_MIN_SDK_VERSION,
    val securityAuditHook: SecurityAuditHook = SecurityAuditHook.DEFAULT,
)

data class PatchSessionResult(
    val outputApk: Path,
    val apkSha256: String,
    val signerCertificateSha256: String,
    val targetPackage: String,
    val matchedSourcePinSha256: String?,
    val mergedSplitCount: Int,
    val appliedPatches: List<String>,
    val runtimeExtensionsMerged: List<String>,
    val strippedOriginalClasses: List<String>,
    val resourcesModified: Boolean,
    val manifestModified: Boolean,
    val unsignedBundle: Boolean,
    val logs: List<String>,
    val auditMetadata: SecurityAuditMetadata,
    val repackSummary: RepackSummary,
    val sidecarAuditReportPath: Path?,
)

/**
 * Orchestrates the full isolated patching lifecycle:
 * 1. Verify `.mrp` Patch Bundle (Ed25519 + zip-slip/zip-bomb gate in Native Core)
 * 2. Merge Split APK Bundle (if needed) and validate Source Certificate Pin
 * 3. Load and execute Patch classes inside [RestrictedPatchClassLoader]
 * 4. Strip modified DEX classes in-place via Native Core, merge `.mre` Runtime Extensions,
 *    and incrementally encode modified ARSC/Manifest chunks
 * 5. Invoke [SecurityAuditHook] (recording `unsignedBundle = true` when dev override is active)
 * 6. Align 4-byte / 16 KiB `.so` in Native Core and sign APK v2/v3 via [ApkSigningService]
 */
class PatcherSession(
    private val splitApkMerger: SplitApkMerger = SplitApkMerger(),
    private val signingService: ApkSigningService = ApkSigningService(),
) {
    companion object {
        private val DEX_ENTRY_REGEX = Regex("""^classes\d*\.dex$""")
        private const val MAX_CLASS_BYTES = 8 * 1024 * 1024
        private const val MAX_MRE_BYTES = 32 * 1024 * 1024
    }

    fun execute(request: PatchSessionRequest): PatchSessionResult {
        val bundleReport = PatchBundleInspector.inspect(
            bundlePath = request.bundlePath,
            trustedKeys = request.trustedKeys,
            allowUnsignedDev = request.allowUnsignedBundle,
        )
        val unsignedBundle = bundleReport.signatureStatus == BundleSignatureStatus.UNSIGNED_DEV_OVERRIDE

        val workDir = Files.createTempDirectory("morph-patch-session-")
        try {
            // Step 2: Resolve Target APK (merge Split APK Bundle if needed) & validate Source Certificate Pin
            val workingTargetApk: Path
            val mergedSplitCount: Int
            val sourceCertHashes: Set<String>

            if (SplitApkMerger.isSplitBundlePath(request.targetApkPath)) {
                val mergedPath = workDir.resolve("merged-target.apk")
                val mergeResult = splitApkMerger.merge(
                    splitBundlePath = request.targetApkPath,
                    outputApkPath = mergedPath,
                    minSdkVersion = request.minSdkVersion,
                )
                workingTargetApk = mergeResult.mergedApkPath
                mergedSplitCount = mergeResult.mergedSplitCount
                sourceCertHashes = mergeResult.sourceCertificateSha256
            } else {
                workingTargetApk = request.targetApkPath.toAbsolutePath().normalize()
                mergedSplitCount = 0
                sourceCertHashes = emptySet()
            }

            val apkInspection = TargetApkInspector.inspect(workingTargetApk)
            val targetPackage = apkInspection.manifest.packageName
                ?: throw IllegalArgumentException(
                    "Target APK '${request.targetApkPath.fileName}' does not declare a package name in AndroidManifest.xml"
                )

            // Collect required Source Certificate Pins from CLI --pin and Capability Manifest targetPackages
            val manifestRule = bundleReport.manifest.targetPackages.firstOrNull {
                it.packageName == targetPackage
            }
            if (bundleReport.manifest.targetPackages.isNotEmpty() && manifestRule == null) {
                throw SecurityException(
                    "Target package '$targetPackage' is not permitted by Patch Bundle '${bundleReport.manifest.bundleId}' " +
                        "(allowed: ${bundleReport.manifest.targetPackages.map { it.packageName }})"
                )
            }

            val requiredPins = buildList {
                addAll(request.explicitPins)
                if (manifestRule != null) {
                    addAll(manifestRule.sourceCertificatePins)
                }
            }

            val matchedPin: String? = if (requiredPins.isNotEmpty()) {
                if (mergedSplitCount > 0) {
                    val normalizedRequired = requiredPins.map(CapabilityManifestParser::normalizeSha256Pin).toSet()
                    sourceCertHashes.firstOrNull { it.lowercase() in normalizedRequired }
                        ?: throw SourceCertificatePinMismatchException(
                            "Source Certificate Pin mismatch for Split APK Bundle '${request.targetApkPath.fileName}': " +
                                "observed=$sourceCertHashes, expected=$normalizedRequired"
                        )
                } else {
                    TargetApkInspector.verifySourceCertificatePin(apkInspection, requiredPins)
                }
            } else {
                null
            }

            // Step 3: Load Patch `.class` entries and Runtime Extensions (`.mre`) from the verified `.mrp`
            val bundleClasses = LinkedHashMap<String, ByteArray>()
            val runtimeExtensions = mutableListOf<Pair<String, ByteArray>>()
            val declaredMreSet = bundleReport.manifest.runtimeExtensions.toSet()

            ZipFile(bundleReport.bundlePath.toFile()).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    when {
                        name.endsWith(".class") && !name.startsWith("META-INF/") -> {
                            val className = name.removeSuffix(".class").replace('/', '.')
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            if (bytes.size > MAX_CLASS_BYTES) {
                                throw SecurityException("Patch class '$className' exceeds maximum size ($MAX_CLASS_BYTES bytes)")
                            }
                            bundleClasses[className] = bytes
                        }
                        name in declaredMreSet -> {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            if (bytes.size > MAX_MRE_BYTES) {
                                throw SecurityException("Runtime Extension '$name' exceeds maximum size ($MAX_MRE_BYTES bytes)")
                            }
                            runtimeExtensions += name to bytes
                        }
                    }
                }
            }

            val sandboxLoader = RestrictedPatchClassLoader(bundleClasses)
            val discoveredPatches = sandboxLoader.discoverPatches()

            // Step 4: Execute patches against DexPatchWorkspace + DexFingerprintEngine + IncrementalResourceEditor
            val dexWorkspace = DexPatchWorkspace.loadFromApk(workingTargetApk, apiLevel = request.minSdkVersion)
            val resourceEditor = IncrementalResourceEditor(workingTargetApk)
            val logs = mutableListOf<String>()
            val appliedPatches = mutableListOf<String>()

            DexFingerprintEngine(
                dexFiles = dexWorkspace.dexFiles,
                resourceIdResolver = { typeName, entryName ->
                    resourceEditor.resolveResourceId(typeName, entryName)
                },
            ).use { fingerprintEngine ->
                val ctx = object : PatchExecutionContext {
                    override val targetPackage: String = targetPackage
                    override val bytecode: BytecodeEditor = dexWorkspace
                    override val resources: ResourceEditor = resourceEditor
                    override fun findMatch(fingerprint: Fingerprint): FingerprintMatch? =
                        fingerprintEngine.findMatch(fingerprint)

                    override fun findAllMatches(fingerprint: Fingerprint): List<FingerprintMatch> =
                        fingerprintEngine.findAllMatches(fingerprint)

                    override fun log(message: String) {
                        logs += message
                    }
                }

                for (patch in discoveredPatches) {
                    if (patch.targetPackages.isNotEmpty() && targetPackage !in patch.targetPackages) {
                        continue
                    }
                    patch.apply(ctx)
                    appliedPatches += patch.id
                }
            }

            // Step 5: Build patched DEX entries (in-place strip + .mre merge) and assemble candidate APK
            val patchedDexResult = dexWorkspace.buildPatchedDexEntries(runtimeExtensions)
            val modifiedArsc = resourceEditor.encodeModifiedResourcesArsc()
            val modifiedManifest = resourceEditor.encodeModifiedManifest()

            val candidateApk = workDir.resolve("candidate-patched.apk")
            assembleCandidateApk(
                sourceApk = workingTargetApk,
                outputApk = candidateApk,
                dexEntries = patchedDexResult.dexEntries,
                modifiedResourcesArsc = modifiedArsc,
                modifiedManifest = modifiedManifest,
            )

            // Step 6: Security Audit hook (extensible for Ticket #7)
            val auditMetadata = request.securityAuditHook.audit(
                SecurityAuditHookContext(
                    targetApkPath = workingTargetApk,
                    candidatePatchedApkPath = candidateApk,
                    targetPackage = targetPackage,
                    bundleReport = bundleReport,
                    appliedPatchIds = appliedPatches.toList(),
                    runtimeExtensionsLoaded = runtimeExtensions.map { it.first },
                    unsignedBundle = unsignedBundle,
                )
            )
            if (auditMetadata.status != "PASSED") {
                throw SecurityException(
                    "Security Audit failed with status '${auditMetadata.status}' for '$targetPackage'"
                )
            }

            // Step 7: 16 KiB .so alignment + embed audit metadata + v2/v3 signing via DeviceKeystoreVault
            val signResult = signingService.alignAndSignApk(
                inputApk = candidateApk,
                outputApk = request.outputApkPath,
                keyMaterial = request.keyMaterial,
                auditMetadata = auditMetadata,
                auditSidecarOutput = request.auditSidecarOutput,
                minSdkVersion = request.minSdkVersion,
            )

            return PatchSessionResult(
                outputApk = signResult.outputApk,
                apkSha256 = signResult.apkSha256,
                signerCertificateSha256 = signResult.signerCertificateSha256,
                targetPackage = targetPackage,
                matchedSourcePinSha256 = matchedPin,
                mergedSplitCount = mergedSplitCount,
                appliedPatches = appliedPatches,
                runtimeExtensionsMerged = runtimeExtensions.map { it.first },
                strippedOriginalClasses = patchedDexResult.strippedOriginalClasses,
                resourcesModified = modifiedArsc != null,
                manifestModified = modifiedManifest != null,
                unsignedBundle = unsignedBundle,
                logs = logs,
                auditMetadata = auditMetadata,
                repackSummary = signResult.repackSummary,
                sidecarAuditReportPath = signResult.sidecarAuditReportPath,
            )
        } finally {
            workDir.toFile().deleteRecursively()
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
