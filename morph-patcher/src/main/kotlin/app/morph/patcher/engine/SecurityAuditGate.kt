package app.morph.patcher.engine

import app.morph.patcher.bundle.PatchBundleInspectionReport
import app.morph.patcher.signing.SecurityAuditMetadata
import java.nio.file.Path

/** Raw DEX payload of a declared `.mre` entry. */
class RuntimeExtensionPayload(val entryName: String, val dexBytes: ByteArray)

/**
 * Everything the Security Audit needs to compare the Target APK with the unsigned candidate.
 * Both paths live in the session's private work directory and disappear when the session ends.
 */
class PatchedApkCandidate(
    /** Target APK after the Split APK Bundle merge, before any Patch ran. */
    val targetApk: Path,
    /** Fully assembled Patched APK candidate: not aligned, not signed. */
    val candidateApk: Path,
    val targetPackage: String,
    val bundle: PatchBundleInspectionReport,
    val appliedPatchIds: List<String>,
    val runtimeExtensions: List<RuntimeExtensionPayload>,
    val dexChanges: PatchedDexResult,
    val unsignedBundle: Boolean,
)

sealed interface SecurityAuditVerdict {
    data class Approved(val metadata: SecurityAuditMetadata) : SecurityAuditVerdict
    data class Rejected(val findings: List<String>) : SecurityAuditVerdict
}

/**
 * Seam between "candidate assembled" and "candidate signed". [PatcherSession] signs only after
 * [SecurityAuditVerdict.Approved]; a rejection or any exception deletes the candidate.
 */
fun interface SecurityAuditGate {
    fun audit(candidate: PatchedApkCandidate): SecurityAuditVerdict
}

/**
 * Placeholder until the real Security Audit lands (#7). It lets the candidate through but records
 * [STATUS] instead of `PASSED`, so `morph-cli verify` refuses the result as unaudited.
 */
object UnauditedGate : SecurityAuditGate {
    const val STATUS: String = "NOT_AUDITED"

    override fun audit(candidate: PatchedApkCandidate): SecurityAuditVerdict =
        SecurityAuditVerdict.Approved(
            SecurityAuditMetadata(status = STATUS, targetPackage = candidate.targetPackage)
        )
}

class SecurityAuditRejectedException(val findings: List<String>) :
    SecurityException("Security Audit rejected the Patched APK candidate: ${findings.joinToString("; ")}")
