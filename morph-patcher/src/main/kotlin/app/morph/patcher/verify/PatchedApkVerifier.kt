package app.morph.patcher.verify

import app.morph.nativecore.ApkAlignmentReport
import app.morph.nativecore.NativeCore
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

class PatchedApkVerifier {
    fun verify(
        apkPath: Path,
        auditReportPath: Path? = null,
        requireAuditReport: Boolean = true,
        minSdkVersion: Int = ApkSigningService.DEFAULT_MIN_SDK_VERSION,
    ): PatchedApkVerificationReport {
        val normalizedApk = apkPath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalizedApk)) { "APK file not found: $normalizedApk" }

        val apkSha256 = ApkSigningService.sha256FileHex(normalizedApk)
        val sigResult = verifySignature(normalizedApk, minSdkVersion)
        val alignmentReport = NativeCore.verifyApkAlignment(normalizedApk)
        val auditResult = verifyAuditReport(
            apkPath = normalizedApk,
            apkSha256 = apkSha256,
            signerCerts = sigResult.signerCertificatesSha256,
            sidecarPath = auditReportPath,
            requireAuditReport = requireAuditReport,
        )

        val allErrors = mutableListOf<String>()
        allErrors += sigResult.errors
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
        requireAuditReport: Boolean,
    ): AuditReportVerificationResult {
        val errors = mutableListOf<String>()
        val (source, rawJson) = if (sidecarPath != null) {
            val normalizedSidecar = sidecarPath.toAbsolutePath().normalize()
            if (!Files.isRegularFile(normalizedSidecar)) {
                return AuditReportVerificationResult(
                    present = false,
                    valid = false,
                    source = "sidecar",
                    metadata = null,
                    errors = listOf("Sidecar Security Audit report not found: $normalizedSidecar"),
                )
            }
            "sidecar" to Files.readString(normalizedSidecar, StandardCharsets.UTF_8)
        } else {
            val embedded = readEmbeddedAuditReport(apkPath)
            if (embedded == null) {
                val missingErrors = if (requireAuditReport) {
                    listOf(
                        "Missing Security Audit metadata (${SecurityAuditMetadata.EMBEDDED_ENTRY_NAME} not embedded and --audit-report not provided)"
                    )
                } else {
                    emptyList()
                }
                return AuditReportVerificationResult(
                    present = false,
                    valid = !requireAuditReport,
                    source = null,
                    metadata = null,
                    errors = missingErrors,
                )
            }
            "embedded" to embedded
        }

        val parsed = try {
            SecurityAuditMetadata.parseJson(rawJson)
        } catch (e: Exception) {
            return AuditReportVerificationResult(
                present = true,
                valid = false,
                source = source,
                metadata = null,
                errors = listOf("Invalid Security Audit metadata ($source): ${e.message}"),
            )
        }

        if (parsed.schemaVersion != 1) {
            errors += "Unsupported Security Audit schemaVersion: ${parsed.schemaVersion}"
        }
        if (parsed.status != "PASSED") {
            errors += "Security Audit status is '${parsed.status}', expected 'PASSED'"
        }
        if (parsed.targetPackage.isBlank()) {
            errors += "Security Audit metadata has empty targetPackage"
        }
        if (parsed.signerCertificateSha256 != null && signerCerts.isNotEmpty()) {
            if (parsed.signerCertificateSha256.lowercase() !in signerCerts.map { it.lowercase() }) {
                errors += "Security Audit signerCertificateSha256 (${parsed.signerCertificateSha256}) does not match APK signer"
            }
        }
        if (source == "sidecar") {
            if (parsed.apkSha256.isNullOrBlank()) {
                errors += "Sidecar Security Audit report must include apkSha256 for integrity binding"
            } else if (!parsed.apkSha256.equals(apkSha256, ignoreCase = true)) {
                errors += "Sidecar Security Audit apkSha256 (${parsed.apkSha256}) does not match APK SHA-256 ($apkSha256)"
            }
        }

        return AuditReportVerificationResult(
            present = true,
            valid = errors.isEmpty(),
            source = source,
            metadata = parsed,
            errors = errors,
        )
    }

    private fun readEmbeddedAuditReport(apkPath: Path): String? {
        ZipFile(apkPath.toFile()).use { zip ->
            val entry = zip.getEntry(SecurityAuditMetadata.EMBEDDED_ENTRY_NAME) ?: return null
            return zip.getInputStream(entry).use { it.readBytes().toString(StandardCharsets.UTF_8) }
        }
    }
}
