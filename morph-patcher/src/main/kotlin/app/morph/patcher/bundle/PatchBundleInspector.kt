package app.morph.patcher.bundle

import app.morph.nativecore.NativeCore
import app.morph.patcher.io.Archives
import app.morph.patcher.keyring.TrustedKeyEntry
import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

enum class BundleSignatureStatus {
    VERIFIED,
    UNSIGNED_DEV_OVERRIDE,
}

data class PatchBundleInspectionReport(
    val bundlePath: Path,
    val signatureStatus: BundleSignatureStatus,
    val signerKeyId: String?,
    val signerPublicKeyHex: String?,
    val signerFingerprintSha256: String?,
    val archiveDigestSha256: String,
    val entryCount: Int,
    val totalCompressedBytes: Long,
    val totalUncompressedBytes: Long,
    val entries: List<String>,
    val manifest: CapabilityManifest,
    /** Binary names of the Patch classes, from the bundle's patch class index. */
    val patchClassNames: List<String> = emptyList(),
)

object PatchBundleInspector {
    const val MANIFEST_ENTRY_NAME: String = "manifest.json"
    const val DEX_ENTRY_NAME: String = "classes.dex"

    /** One binary class name per line: which classes of the bundle are Patches. */
    const val PATCH_INDEX_ENTRY_NAME: String = "patches.idx"

    private const val MAX_MANIFEST_BYTES = 1024L * 1024
    private const val MAX_DEX_BYTES = 32L * 1024 * 1024

    /** `classes.dex` must run on API 26, which reads DEX 035, 037, and 038. */
    private val API_26_DEX_MAGIC = listOf("035", "037", "038").map { "dex\n$it\u0000" }
    private val CLASS_NAME = Regex("""[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*""")

    fun signBundle(bundlePath: Path, secretSeed: ByteArray): String {
        val normalized = bundlePath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalized)) {
            "Patch Bundle not found: $normalized"
        }
        return NativeCore.signPatchBundle(normalized, secretSeed)
    }

    /**
     * Verifies a `.mrp` Patch Bundle through Native Core (Ed25519 signature + pre-extraction ZIP
     * security gate) BEFORE opening the archive on the JVM, then reads only `manifest.json`
     * without loading or executing any Patch bytecode.
     */
    fun inspect(
        bundlePath: Path,
        trustedKeys: List<TrustedKeyEntry>,
        allowUnsignedDev: Boolean = false,
    ): PatchBundleInspectionReport {
        val normalized = bundlePath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalized)) {
            "Patch Bundle not found: $normalized"
        }

        val trustedPubKeys = trustedKeys.map { TrustedKeyringStore.fromHex(it.publicKeyHex) }
        val nativeJson = NativeCore.verifyPatchBundle(
            path = normalized,
            trustedPublicKeys = trustedPubKeys,
            allowUnsignedDev = allowUnsignedDev,
        )

        val parsed = parseNativeReport(nativeJson)
        if (MANIFEST_ENTRY_NAME !in parsed.entries) {
            throw SecurityException("Patch Bundle is missing required '$MANIFEST_ENTRY_NAME'")
        }

        fun read(name: String, maxBytes: Long): ByteArray = ZipFile(normalized.toFile()).use { zip ->
            val entry = zip.getEntry(name)
                ?: throw SecurityException("Patch Bundle is missing required '$name'")
            Archives.readEntry(zip, entry, maxBytes)
        }
        val manifestJson = read(MANIFEST_ENTRY_NAME, MAX_MANIFEST_BYTES).toString(StandardCharsets.UTF_8)

        val manifest = CapabilityManifestParser.parse(manifestJson)
        for (ext in manifest.runtimeExtensions) {
            if (ext !in parsed.entries) {
                throw SecurityException(
                    "Capability Manifest declares Runtime Extension '$ext' which is missing from Patch Bundle"
                )
            }
        }

        val patchClassNames = validatePatchCode(
            dex = read(DEX_ENTRY_NAME, MAX_DEX_BYTES),
            index = read(PATCH_INDEX_ENTRY_NAME, MAX_MANIFEST_BYTES).toString(StandardCharsets.UTF_8),
            entries = parsed.entries,
            declaresPatches = manifest.patches.isNotEmpty(),
        )

        val matchedKey = parsed.signerPublicKeyHex?.let { hex ->
            trustedKeys.firstOrNull { it.publicKeyHex.equals(hex, ignoreCase = true) }
        }

        return PatchBundleInspectionReport(
            bundlePath = normalized,
            signatureStatus = parsed.signatureStatus,
            signerKeyId = matchedKey?.id,
            signerPublicKeyHex = parsed.signerPublicKeyHex,
            signerFingerprintSha256 = parsed.signerFingerprintSha256,
            archiveDigestSha256 = parsed.archiveDigestSha256,
            entryCount = parsed.entryCount,
            totalCompressedBytes = parsed.totalCompressedBytes,
            totalUncompressedBytes = parsed.totalUncompressedBytes,
            entries = parsed.entries,
            manifest = manifest,
            patchClassNames = patchClassNames,
        )
    }

    private data class NativeVerificationResult(
        val signatureStatus: BundleSignatureStatus,
        val signerPublicKeyHex: String?,
        val signerFingerprintSha256: String?,
        val archiveDigestSha256: String,
        val entryCount: Int,
        val totalCompressedBytes: Long,
        val totalUncompressedBytes: Long,
        val entries: List<String>,
    )

    private fun parseNativeReport(json: String): NativeVerificationResult {
        val obj = SimpleJson.parse(json) as? JsonValue.Obj
            ?: throw IllegalStateException("Malformed Native Core verification report")

        val statusRaw = (obj.entries["signatureStatus"] as? JsonValue.Str)?.value
            ?: throw IllegalStateException("Missing signatureStatus in Native Core report")
        val status = when (statusRaw) {
            "VERIFIED" -> BundleSignatureStatus.VERIFIED
            "UNSIGNED_DEV_OVERRIDE" -> BundleSignatureStatus.UNSIGNED_DEV_OVERRIDE
            else -> throw IllegalStateException("Unknown signatureStatus '$statusRaw'")
        }

        val signerPub = (obj.entries["signerPublicKeyHex"] as? JsonValue.Str)?.value
        val signerFp = (obj.entries["signerFingerprintSha256"] as? JsonValue.Str)?.value
        val digest = (obj.entries["archiveDigestSha256"] as? JsonValue.Str)?.value
            ?: throw IllegalStateException("Missing archiveDigestSha256 in Native Core report")
        val entryCount = (obj.entries["entryCount"] as? JsonValue.Num)?.asInt()
            ?: throw IllegalStateException("Missing entryCount in Native Core report")
        val totalComp = (obj.entries["totalCompressedBytes"] as? JsonValue.Num)?.asLong()
            ?: throw IllegalStateException("Missing totalCompressedBytes in Native Core report")
        val totalUncomp = (obj.entries["totalUncompressedBytes"] as? JsonValue.Num)?.asLong()
            ?: throw IllegalStateException("Missing totalUncompressedBytes in Native Core report")
        val entries = (obj.entries["entries"] as? JsonValue.Arr)?.items?.map {
            (it as? JsonValue.Str)?.value
                ?: throw IllegalStateException("Non-string entry in Native Core report")
        } ?: throw IllegalStateException("Missing entries in Native Core report")

        return NativeVerificationResult(
            signatureStatus = status,
            signerPublicKeyHex = signerPub,
            signerFingerprintSha256 = signerFp,
            archiveDigestSha256 = digest,
            entryCount = entryCount,
            totalCompressedBytes = totalComp,
            totalUncompressedBytes = totalUncomp,
            entries = entries,
        )
    }

    /**
     * Statically checks the two forms of Patch bytecode and the patch class index against each
     * other. Nothing is loaded.
     */
    private fun validatePatchCode(
        dex: ByteArray,
        index: String,
        entries: List<String>,
        declaresPatches: Boolean,
    ): List<String> {
        if (dex.size < 8 || String(dex, 0, 8, StandardCharsets.US_ASCII) !in API_26_DEX_MAGIC) {
            throw SecurityException("'$DEX_ENTRY_NAME' is not a DEX file that API 26 can load")
        }
        val dexClasses = try {
            DexBackedDexFile.fromInputStream(null, ByteArrayInputStream(dex)).classes.map { it.type }.toSet()
        } catch (e: Exception) {
            throw SecurityException("'$DEX_ENTRY_NAME' is unreadable: ${e.message}", e)
        }
        fun inDex(className: String) = "L${className.replace('.', '/')};" in dexClasses

        val jvmClasses = entries.filter { it.endsWith(".class") }.map { it.removeSuffix(".class").replace('/', '.') }
        jvmClasses.firstOrNull { !inDex(it) }?.let {
            throw SecurityException("'$DEX_ENTRY_NAME' does not define the bundle class $it")
        }

        val indexed = index.lines().map { it.trim() }.filter { it.isNotEmpty() }
        if (declaresPatches && indexed.isEmpty()) {
            throw SecurityException("The patch class index '$PATCH_INDEX_ENTRY_NAME' is empty")
        }
        val seen = HashSet<String>()
        val available = jvmClasses.toSet()
        for (name in indexed) {
            if (!CLASS_NAME.matches(name) || name !in available) {
                throw SecurityException("Patch class index names $name, which is not a .class entry of the bundle")
            }
            if (!seen.add(name)) throw SecurityException("Patch class index names $name twice")
        }
        return indexed
    }
}
