package app.morph.patcher.bundle

import app.morph.nativecore.NativeCore
import app.morph.patcher.keyring.TrustedKeyEntry
import app.morph.patcher.keyring.TrustedKeyringStore
import java.io.ByteArrayOutputStream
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
)

object PatchBundleInspector {
    const val MANIFEST_ENTRY_NAME: String = "manifest.json"
    private const val MAX_MANIFEST_BYTES: Int = 1024 * 1024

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

        val manifestJson = ZipFile(normalized.toFile()).use { zip ->
            val entry = zip.getEntry(MANIFEST_ENTRY_NAME)
                ?: throw SecurityException("Patch Bundle is missing required '$MANIFEST_ENTRY_NAME'")
            zip.getInputStream(entry).use { stream ->
                readBoundedUtf8(stream, MAX_MANIFEST_BYTES)
            }
        }

        val manifest = CapabilityManifestParser.parse(manifestJson)
        for (ext in manifest.runtimeExtensions) {
            if (ext !in parsed.entries) {
                throw SecurityException(
                    "Capability Manifest declares Runtime Extension '$ext' which is missing from Patch Bundle"
                )
            }
        }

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

    private fun readBoundedUtf8(stream: java.io.InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                throw SecurityException("Capability Manifest exceeds maximum allowed size ($maxBytes bytes)")
            }
            out.write(buf, 0, read)
        }
        return out.toString(StandardCharsets.UTF_8)
    }
}
