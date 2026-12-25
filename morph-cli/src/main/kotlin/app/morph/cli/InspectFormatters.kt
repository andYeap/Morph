package app.morph.cli

import app.morph.patcher.apk.TargetApkInspectionReport
import app.morph.patcher.bundle.PatchBundleInspectionReport
import app.morph.patcher.bundle.jsonString
import app.morph.patcher.bundle.jsonStringArray
import app.morph.patcher.bundle.jsonStringOrNull

/* Tampilan teks dan JSON untuk `morph-cli inspect`. */

internal fun formatBundleText(report: PatchBundleInspectionReport): String {
    val m = report.manifest
    val sb = StringBuilder()
    sb.line("Patch Bundle Inspection")
    sb.line("=======================")
    sb.line("Path             : ${report.bundlePath}")
    sb.line("Signature Status : ${report.signatureStatus.name}")
    if (report.signerKeyId != null) {
        sb.line("Signer Key ID    : ${report.signerKeyId}")
    }
    if (report.signerFingerprintSha256 != null) {
        sb.line("Signer SHA-256   : ${report.signerFingerprintSha256}")
    }
    sb.line("Archive SHA-256  : ${report.archiveDigestSha256}")
    sb.line("Entries          : ${report.entryCount} (${report.totalCompressedBytes} -> ${report.totalUncompressedBytes} bytes)")
    sb.line()
    sb.line("Capability Manifest (schema v${m.schemaVersion})")
    sb.line("  Bundle ID      : ${m.bundleId}")
    sb.line("  Min Engine     : ${m.minPatcherEngineVersion}")
    sb.line("  Bundle Name    : ${m.bundleName}")
    sb.line("  Version        : ${m.version}")
    sb.line("  Max Added Cls  : ${m.capabilities.maxAddedClasses}")
    sb.line("  Class Prefixes : ${if (m.capabilities.allowedClassPrefixes.isEmpty()) "(none)" else m.capabilities.allowedClassPrefixes.joinToString(", ")}")
    sb.line("  Permissions    : ${if (m.capabilities.allowedPermissions.isEmpty()) "(none)" else m.capabilities.allowedPermissions.joinToString(", ")}")
    sb.line("  Exported Comp. : ${if (m.capabilities.allowedExportedComponents.isEmpty()) "(none)" else m.capabilities.allowedExportedComponents.joinToString(", ")}")
    sb.line("  Native Libs    : ${if (m.capabilities.allowedNativeLibraries.isEmpty()) "(none)" else m.capabilities.allowedNativeLibraries.joinToString(", ")}")
    sb.line("  Network Hosts  : ${if (m.capabilities.allowedNetworkHosts.isEmpty()) "(none)" else m.capabilities.allowedNetworkHosts.joinToString(", ")}")
    sb.line("  Runtime Ext.   : ${if (m.runtimeExtensions.isEmpty()) "(none)" else m.runtimeExtensions.joinToString(", ")}")
    if (m.targetPackages.isNotEmpty()) {
        sb.line("  Target Packages:")
        for (tp in m.targetPackages) {
            val versions = if (tp.allowedVersions.isEmpty()) "*" else tp.allowedVersions.joinToString(", ")
            sb.line("    - ${tp.packageName} (versions: $versions, pins: ${tp.sourceCertificatePins.size})")
        }
    }
    sb.line("  Patches (${m.patches.size}):")
    for (p in m.patches) {
        sb.line("    - ${p.id}: ${p.name}")
    }
    return sb.toString()
}

internal fun formatBundleJson(report: PatchBundleInspectionReport): String {
    val m = report.manifest
    val targetPkgsJson = m.targetPackages.joinToString(",") { tp ->
        "{\"packageName\":${jsonString(tp.packageName)}," +
            "\"allowedVersions\":${jsonStringArray(tp.allowedVersions)}," +
            "\"sourceCertificatePins\":${jsonStringArray(tp.sourceCertificatePins)}}"
    }
    val patchesJson = m.patches.joinToString(",") { p ->
        "{\"id\":${jsonString(p.id)}," +
            "\"name\":${jsonString(p.name)}," +
            "\"description\":${jsonString(p.description)}," +
            "\"targetPackages\":${jsonStringArray(p.targetPackages)}}"
    }
    val cap = m.capabilities
    val capJson = "{" +
        "\"allowedPermissions\":${jsonStringArray(cap.allowedPermissions)}," +
        "\"allowedExportedComponents\":${jsonStringArray(cap.allowedExportedComponents)}," +
        "\"allowedNativeLibraries\":${jsonStringArray(cap.allowedNativeLibraries)}," +
        "\"allowedNetworkHosts\":${jsonStringArray(cap.allowedNetworkHosts)}," +
        "\"maxAddedClasses\":${cap.maxAddedClasses}," +
        "\"allowedClassPrefixes\":${jsonStringArray(cap.allowedClassPrefixes)}" +
        "}"
    val manifestJson = "{" +
        "\"schemaVersion\":${m.schemaVersion}," +
        "\"bundleId\":${jsonString(m.bundleId)}," +
        "\"bundleName\":${jsonString(m.bundleName)}," +
        "\"version\":${jsonString(m.version)}," +
        "\"minPatcherEngineVersion\":${jsonString(m.minPatcherEngineVersion)}," +
        "\"targetPackages\":[$targetPkgsJson]," +
        "\"capabilities\":$capJson," +
        "\"patches\":[$patchesJson]," +
        "\"runtimeExtensions\":${jsonStringArray(m.runtimeExtensions)}" +
        "}"

    return "{" +
        "\"kind\":\"patch-bundle\"," +
        "\"path\":${jsonString(report.bundlePath.toString())}," +
        "\"signatureStatus\":\"${report.signatureStatus.name}\"," +
        "\"signerKeyId\":${jsonStringOrNull(report.signerKeyId)}," +
        "\"signerPublicKeyHex\":${jsonStringOrNull(report.signerPublicKeyHex)}," +
        "\"signerFingerprintSha256\":${jsonStringOrNull(report.signerFingerprintSha256)}," +
        "\"archiveDigestSha256\":${jsonString(report.archiveDigestSha256)}," +
        "\"entryCount\":${report.entryCount}," +
        "\"totalCompressedBytes\":${report.totalCompressedBytes}," +
        "\"totalUncompressedBytes\":${report.totalUncompressedBytes}," +
        "\"manifest\":$manifestJson" +
        "}"
}

internal fun formatApkText(
    report: TargetApkInspectionReport,
    pinChecked: Boolean,
    matchedPinSha256: String?,
): String {
    val sb = StringBuilder()
    sb.line("Target APK Inspection")
    sb.line("=====================")
    sb.line("Path             : ${report.apkPath}")
    sb.line("Package          : ${report.manifest.packageName ?: "(unknown)"}")
    sb.line("Version Name     : ${report.manifest.versionName ?: "(unknown)"}")
    sb.line("Version Code     : ${report.manifest.versionCode?.toString() ?: "(unknown)"}")
    sb.line("SDK (min/target) : ${report.manifest.minSdkVersion ?: "?"}/${report.manifest.targetSdkVersion ?: "?"}")
    sb.line("ABIs             : ${if (report.abis.isEmpty()) "(none / pure DEX)" else report.abis.joinToString(", ")}")
    sb.line("Signature Valid  : ${report.signatureVerified}")
    sb.line("Signing Schemes  : ${if (report.signatureSchemes.isEmpty()) "(none)" else report.signatureSchemes.joinToString(", ")}")
    sb.line("Signer Certs (${report.signerCertificates.size}):")
    for (cert in report.signerCertificates) {
        sb.line("  - sha256=${cert.sha256Hex}")
        sb.line("    subject=${cert.subjectDn}")
    }
    if (pinChecked) {
        sb.line("Certificate Pin  : MATCHED ($matchedPinSha256)")
    }
    return sb.toString()
}

internal fun formatApkJson(
    report: TargetApkInspectionReport,
    pinChecked: Boolean,
    matchedPinSha256: String?,
): String {
    val certsJson = report.signerCertificates.joinToString(",") { cert ->
        "{\"subjectDn\":${jsonString(cert.subjectDn)}," +
            "\"issuerDn\":${jsonString(cert.issuerDn)}," +
            "\"sha256Hex\":${jsonString(cert.sha256Hex)}," +
            "\"serialNumberHex\":${jsonString(cert.serialNumberHex)}}"
    }
    return "{" +
        "\"kind\":\"target-apk\"," +
        "\"path\":${jsonString(report.apkPath.toString())}," +
        "\"packageName\":${jsonStringOrNull(report.manifest.packageName)}," +
        "\"versionName\":${jsonStringOrNull(report.manifest.versionName)}," +
        "\"versionCode\":${report.manifest.versionCode ?: "null"}," +
        "\"minSdkVersion\":${report.manifest.minSdkVersion ?: "null"}," +
        "\"targetSdkVersion\":${report.manifest.targetSdkVersion ?: "null"}," +
        "\"abis\":${jsonStringArray(report.abis)}," +
        "\"signatureVerified\":${report.signatureVerified}," +
        "\"signatureSchemes\":${jsonStringArray(report.signatureSchemes)}," +
        "\"signerCertificates\":[$certsJson]," +
        "\"pinChecked\":$pinChecked," +
        "\"pinMatched\":${matchedPinSha256 != null}," +
        "\"matchedPinSha256\":${jsonStringOrNull(matchedPinSha256)}" +
        "}"
}
