package app.morph.patcher.engine

import app.morph.patcher.apk.SourceCertificatePinMismatchException
import app.morph.patcher.apk.TargetApkInspectionReport
import app.morph.patcher.apk.TargetApkInspector
import app.morph.patcher.bundle.CapabilityManifest

internal data class VerifiedSource(val packageName: String, val matchedPinSha256: String)

/**
 * Checks package, version, and Source Certificate Pin of a Target APK (or of every member of a
 * Split APK Bundle) against the Capability Manifest and the pins given by the user.
 */
internal fun verifySource(
    members: List<TargetApkInspectionReport>,
    capabilityManifest: CapabilityManifest,
    explicitPins: List<String>,
): VerifiedSource {
    val packageName = members.map { it.manifest.packageName }.distinct().singleOrNull()
        ?: throw IllegalArgumentException("Target APK must declare exactly one package name in AndroidManifest.xml")

    val rules = capabilityManifest.targetPackages
    val rule = rules.firstOrNull { it.packageName == packageName }
    if (rules.isNotEmpty() && rule == null) {
        throw SecurityException(
            "Target package '$packageName' is not permitted by Patch Bundle '${capabilityManifest.bundleId}' " +
                "(allowed: ${rules.map { it.packageName }})"
        )
    }
    if (rule != null && rule.allowedVersions.isNotEmpty()) {
        val versionName = members.firstNotNullOfOrNull { it.manifest.versionName }
        if (versionName !in rule.allowedVersions) {
            throw SecurityException(
                "Version '$versionName' of '$packageName' is not permitted by Patch Bundle " +
                    "'${capabilityManifest.bundleId}' (allowed: ${rule.allowedVersions})"
            )
        }
    }

    // Each source of pins must match on its own: `--pin` narrows the manifest, it never widens it.
    val pinSets = listOf(explicitPins, rule?.sourceCertificatePins.orEmpty()).filter { it.isNotEmpty() }
    if (pinSets.isEmpty()) {
        throw SourceCertificatePinMismatchException(
            "No Source Certificate Pin is available for '$packageName': the Capability Manifest declares none, " +
                "so provide the original developer certificate SHA-256 explicitly (--pin)"
        )
    }
    val matched = pinSets.flatMap { pins ->
        members.map { TargetApkInspector.verifySourceCertificatePin(it, pins) }
    }
    return VerifiedSource(packageName, matched.first())
}
