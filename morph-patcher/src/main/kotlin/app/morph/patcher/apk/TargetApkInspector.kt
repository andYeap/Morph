package app.morph.patcher.apk

import app.morph.patcher.bundle.CapabilityManifestParser
import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.apksig.ApkVerifier
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

class SourceCertificatePinMismatchException(message: String) : SecurityException(message)

data class ApkSignerCertInfo(
    val subjectDn: String,
    val issuerDn: String,
    val sha256Hex: String,
    val serialNumberHex: String,
)

data class TargetApkInspectionReport(
    val apkPath: Path,
    val manifest: ApkManifestInfo,
    val abis: List<String>,
    val signatureVerified: Boolean,
    val signatureSchemes: List<String>,
    val signerCertificates: List<ApkSignerCertInfo>,
    val verificationErrors: List<String>,
)

object TargetApkInspector {
    private const val MIN_CHECKED_SDK: Int = 21
    private const val FIRST_V2_SDK: Int = 24
    private const val MAX_MANIFEST_BYTES: Int = 4 * 1024 * 1024

    fun inspect(apkPath: Path): TargetApkInspectionReport {
        val normalized = apkPath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalized)) {
            "Target APK not found: $normalized"
        }

        val apkFile = normalized.toFile()
        var manifestInfo = ApkManifestInfo()
        val abis = LinkedHashSet<String>()

        ZipFile(apkFile).use { zip ->
            val manifestEntry = zip.getEntry("AndroidManifest.xml")
            if (manifestEntry != null) {
                val manifestBytes = zip.getInputStream(manifestEntry).use { stream ->
                    readBoundedBytes(stream, MAX_MANIFEST_BYTES)
                }
                manifestInfo = AndroidBinaryXmlParser.parseManifest(manifestBytes)
            }

            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val name = entries.nextElement().name
                if (name.startsWith("lib/") && name.endsWith(".so")) {
                    val parts = name.split('/')
                    if (parts.size == 3 && parts[1].isNotBlank()) {
                        abis.add(parts[1])
                    }
                }
            }
        }

        // Apps with minSdkVersion 24+ may omit the v1 scheme, which only older platforms need.
        val declaredMinSdk = manifestInfo.minSdkVersion ?: 0
        val verifyResult = verifySignature(apkFile, MIN_CHECKED_SDK).let { result ->
            if (!result.isVerified && declaredMinSdk >= FIRST_V2_SDK) verifySignature(apkFile, declaredMinSdk) else result
        }

        val schemes = buildList {
            if (verifyResult.isVerifiedUsingV1Scheme) add("v1")
            if (verifyResult.isVerifiedUsingV2Scheme) add("v2")
            if (verifyResult.isVerifiedUsingV3Scheme) add("v3")
            if (verifyResult.isVerifiedUsingV31Scheme) add("v3.1")
        }

        val certs = verifyResult.signerCertificates.map { cert ->
            ApkSignerCertInfo(
                subjectDn = cert.subjectX500Principal.name,
                issuerDn = cert.issuerX500Principal.name,
                sha256Hex = TrustedKeyringStore.sha256Hex(cert.encoded),
                serialNumberHex = cert.serialNumber.toString(16),
            )
        }

        val errors = verifyResult.allErrors.map { it.toString() }

        return TargetApkInspectionReport(
            apkPath = normalized,
            manifest = manifestInfo,
            abis = abis.sorted(),
            signatureVerified = verifyResult.isVerified,
            signatureSchemes = schemes,
            signerCertificates = certs,
            verificationErrors = errors,
        )
    }

    private fun verifySignature(apkFile: File, minCheckedSdk: Int): ApkVerifier.Result =
        ApkVerifier.Builder(apkFile).setMinCheckedPlatformVersion(minCheckedSdk).build().verify()

    /**
     * Validates that the Target APK has a cryptographically verified signature whose certificate
     * SHA-256 matches at least one expected Source Certificate Pin.
     */
    fun verifySourceCertificatePin(
        report: TargetApkInspectionReport,
        expectedPins: Collection<String>,
    ): String {
        require(expectedPins.isNotEmpty()) {
            "At least one Source Certificate Pin (SHA-256) must be provided"
        }
        val normalizedPins = expectedPins.map(CapabilityManifestParser::normalizeSha256Pin).toSet()

        if (!report.signatureVerified || report.signerCertificates.isEmpty()) {
            throw SourceCertificatePinMismatchException(
                "Target APK '${report.apkPath.fileName}' does not have a verified APK signature; " +
                    "cannot satisfy Source Certificate Pin (${report.verificationErrors.joinToString("; ")})"
            )
        }

        val matched = report.signerCertificates.firstOrNull { cert ->
            cert.sha256Hex.lowercase() in normalizedPins
        } ?: throw SourceCertificatePinMismatchException(
            "Source Certificate Pin mismatch for '${report.apkPath.fileName}': " +
                "observed=${report.signerCertificates.map { it.sha256Hex }}, expected=$normalizedPins"
        )

        return matched.sha256Hex
    }

    private fun readBoundedBytes(stream: java.io.InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                throw SecurityException("AndroidManifest.xml exceeds maximum allowed size ($maxBytes bytes)")
            }
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }
}
