package app.morph.patcher.verify

import app.morph.patcher.io.Digests
import app.morph.nativecore.ApkAlignmentReport
import app.morph.nativecore.NativeCore
import app.morph.patcher.apk.AndroidBinaryXmlParser
import app.morph.patcher.audit.AuditStatus
import app.morph.patcher.io.Archives
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.PublicTestKeyGuard
import app.morph.patcher.keystore.PublicTestKeyRejectedException
import app.morph.patcher.signing.ApkSigningService
import app.morph.patcher.signing.SecurityAuditMetadata
import com.android.apksig.ApkVerifier
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

data class SignatureVerificationResult(
    val verified: Boolean,
    val v1Verified: Boolean,
    val v2Verified: Boolean,
    val v3Verified: Boolean,
    val signerCertificatesSha256: List<String>,
    val publicTestKeyRejected: Boolean,
    val errors: List<String>,
)

data class AuditReportVerificationResult(
    val present: Boolean,
    val valid: Boolean,
    val source: String?, // "embedded" | "sidecar" | null
    val metadata: SecurityAuditMetadata?,
    val errors: List<String>,
)

data class PatchedApkVerificationReport(
    val apkPath: Path,
    val apkSha256: String,
    val valid: Boolean,
    val signature: SignatureVerificationResult,
    val alignment: ApkAlignmentReport,
    val auditReport: AuditReportVerificationResult,
    val errors: List<String>,
)

/**
 * Pemeriksaan Patched APK yang fail-closed. APK wajib ditandatangani sertifikat [vault] dan membawa
 * laporan Security Audit lengkap yang ikut ditandatangani. Tidak ada flag yang melonggarkannya.
 */
class PatchedApkVerifier(private val vault: DeviceKeystoreVault) {
    private companion object {
        const val MAX_REPORT_BYTES = 8L * 1024 * 1024
        const val MAX_MANIFEST_BYTES = 4L * 1024 * 1024
    }

    /** [auditReportPath] menambah pemeriksaan laporan sidecar; laporan di dalam APK selalu wajib. */
    fun verify(
        apkPath: Path,
        auditReportPath: Path? = null,
        minSdkVersion: Int = ApkSigningService.DEFAULT_MIN_SDK_VERSION,
    ): PatchedApkVerificationReport {
        val normalizedApk = apkPath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalizedApk)) { "APK file not found: $normalizedApk" }

        val apkSha256 = Digests.sha256Hex(normalizedApk)
        val sigResult = verifySignature(normalizedApk, minSdkVersion)
        val signerErrors = verifySigner(sigResult.signerCertificatesSha256)
        val alignmentReport = NativeCore.verifyApkAlignment(normalizedApk)
        val auditResult = verifyAuditReport(
            apkPath = normalizedApk,
            apkSha256 = apkSha256,
            signerCerts = sigResult.signerCertificatesSha256,
            sidecarPath = auditReportPath,
        )

        val allErrors = mutableListOf<String>()
        allErrors += sigResult.errors
        allErrors += signerErrors
        allErrors += alignmentReport.violations
        allErrors += auditResult.errors

        val overallValid = sigResult.verified &&
            sigResult.v2Verified &&
            sigResult.v3Verified &&
            !sigResult.publicTestKeyRejected &&
            alignmentReport.aligned &&
            auditResult.valid &&
            allErrors.isEmpty()

        return PatchedApkVerificationReport(
            apkPath = normalizedApk,
            apkSha256 = apkSha256,
            valid = overallValid,
            signature = sigResult,
            alignment = alignmentReport,
            auditReport = auditResult,
            errors = allErrors,
        )
    }

    private fun verifySigner(signerCerts: List<String>): List<String> {
        val expected = try {
            vault.info().certificateSha256
        } catch (e: Exception) {
            return listOf("Cannot check the APK signer against the local Device Keystore Vault: ${e.message}")
        }
        if (signerCerts.size == 1 && signerCerts.single().equals(expected, ignoreCase = true)) return emptyList()
        return listOf("APK signer does not belong to this Device Keystore Vault (expected certificate $expected)")
    }

    private fun verifySignature(apkPath: Path, minSdkVersion: Int): SignatureVerificationResult {
        val errors = mutableListOf<String>()
        val result = try {
            ApkVerifier.Builder(apkPath.toFile())
                .setMinCheckedPlatformVersion(minSdkVersion)
                .build()
                .verify()
        } catch (e: Exception) {
            return SignatureVerificationResult(
                verified = false,
                v1Verified = false,
                v2Verified = false,
                v3Verified = false,
                signerCertificatesSha256 = emptyList(),
                publicTestKeyRejected = false,
                errors = listOf("APK signature verification failed: ${e.message}"),
            )
        }

        for (issue in result.allErrors) {
            errors += issue.toString()
        }
        if (!result.isVerified) {
            if (errors.isEmpty()) {
                errors += "APK signature is not verified"
            }
        }
        if (!result.isVerifiedUsingV2Scheme) {
            errors += "APK Signature Scheme v2 is missing or invalid"
        }
        if (!result.isVerifiedUsingV3Scheme) {
            errors += "APK Signature Scheme v3 is missing or invalid"
        }

        val certFingerprints = mutableListOf<String>()
        var rejectedTestKey = false
        for (cert in result.signerCertificates) {
            val sha256 = TrustedKeyringStore.sha256Hex(cert.encoded)
            certFingerprints += sha256
            try {
                PublicTestKeyGuard.rejectIfPublicTestKey("apk-signer", cert)
            } catch (e: PublicTestKeyRejectedException) {
                rejectedTestKey = true
                errors += e.message ?: "Public testkey certificate rejected"
            }
        }

        return SignatureVerificationResult(
            verified = result.isVerified && result.isVerifiedUsingV2Scheme && result.isVerifiedUsingV3Scheme && !rejectedTestKey,
            v1Verified = result.isVerifiedUsingV1Scheme,
            v2Verified = result.isVerifiedUsingV2Scheme,
            v3Verified = result.isVerifiedUsingV3Scheme,
            signerCertificatesSha256 = certFingerprints,
            publicTestKeyRejected = rejectedTestKey,
            errors = errors,
        )
    }

    private fun verifyAuditReport(
        apkPath: Path,
        apkSha256: String,
        signerCerts: List<String>,
        sidecarPath: Path?,
    ): AuditReportVerificationResult {
        val source = if (sidecarPath == null) "embedded" else "sidecar"
        fun failed(present: Boolean, error: String) =
            AuditReportVerificationResult(present, valid = false, source = source, metadata = null, errors = listOf(error))

        val embedded = try {
            val json = readEntry(apkPath, SecurityAuditMetadata.EMBEDDED_ENTRY_NAME, MAX_REPORT_BYTES)
                ?: return failed(
                    false,
                    "Missing Security Audit metadata: ${SecurityAuditMetadata.EMBEDDED_ENTRY_NAME} is not in the APK",
                )
            SecurityAuditMetadata.parseJson(json.toString(StandardCharsets.UTF_8))
        } catch (e: Exception) {
            return failed(true, "Invalid Security Audit metadata (embedded): ${e.message}")
        }

        val errors = mutableListOf<String>()
        if (embedded.schemaVersion != 1) {
            errors += "Unsupported Security Audit schemaVersion: ${embedded.schemaVersion}"
        }
        if (embedded.status != AuditStatus.PASSED) {
            errors += "Security Audit status is '${embedded.status}', expected 'PASSED'"
        }
        val apkPackage = try {
            readEntry(apkPath, "AndroidManifest.xml", MAX_MANIFEST_BYTES)
                ?.let { AndroidBinaryXmlParser.parseManifest(it).packageName }
        } catch (e: Exception) {
            null
        }
        if (apkPackage == null || embedded.targetPackage != apkPackage) {
            errors += "Security Audit targetPackage '${embedded.targetPackage}' does not match the APK package '$apkPackage'"
        }
        val signer = embedded.signerCertificateSha256.orEmpty()
        if (signerCerts.none { it.equals(signer, ignoreCase = true) }) {
            errors += "Security Audit signerCertificateSha256 ($signer) does not match APK signer"
        }

        if (sidecarPath != null) {
            val normalized = sidecarPath.toAbsolutePath().normalize()
            if (!Files.isRegularFile(normalized)) {
                return failed(false, "Sidecar Security Audit report not found: $normalized")
            }
            val sidecar = try {
                val json = Files.newInputStream(normalized).use {
                    Archives.readBounded(it, MAX_REPORT_BYTES, "Sidecar report")
                }
                SecurityAuditMetadata.parseJson(json.toString(StandardCharsets.UTF_8))
            } catch (e: Exception) {
                return failed(true, "Invalid Security Audit metadata (sidecar): ${e.message}")
            }
            if (!apkSha256.equals(sidecar.apkSha256, ignoreCase = true)) {
                errors += "Sidecar Security Audit apkSha256 (${sidecar.apkSha256}) does not match APK SHA-256 ($apkSha256)"
            }
            if (sidecar.copy(apkSha256 = embedded.apkSha256) != embedded) {
                errors += "Sidecar Security Audit report differs from the report inside the APK"
            }
        }

        return AuditReportVerificationResult(
            present = true,
            valid = errors.isEmpty(),
            source = source,
            metadata = embedded,
            errors = errors,
        )
    }

    private fun readEntry(apkPath: Path, name: String, maxBytes: Long): ByteArray? =
        ZipFile(apkPath.toFile()).use { zip -> zip.getEntry(name)?.let { Archives.readEntry(zip, it, maxBytes) } }
}
