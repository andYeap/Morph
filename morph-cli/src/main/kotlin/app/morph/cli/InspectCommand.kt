package app.morph.cli

import app.morph.patcher.apk.SourceCertificatePinMismatchException
import app.morph.patcher.apk.TargetApkInspectionReport
import app.morph.patcher.apk.TargetApkInspector
import app.morph.patcher.bundle.BundleSignatureStatus
import app.morph.patcher.bundle.PatchBundleInspectionReport
import app.morph.patcher.bundle.PatchBundleInspector
import app.morph.patcher.keyring.TrustedKeyringStore
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path

internal class InspectCommand(
    private val keyringStoreProvider: () -> TrustedKeyringStore,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    private enum class ArtifactKind {
        TARGET_APK,
        PATCH_BUNDLE,
    }

    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage()
            return 0
        }

        var asJson = false
        var allowUnsignedBundle = false
        val pins = mutableListOf<String>()
        val positional = mutableListOf<String>()

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--json" -> asJson = true
                "--allow-unsigned-bundle" -> allowUnsignedBundle = true
                "--pin" -> {
                    if (i + 1 >= args.size) {
                        err.println("Error: --pin requires a 64-character SHA-256 hex digest")
                        return 2
                    }
                    pins.add(args[++i])
                }
                else -> {
                    if (arg.startsWith("-")) {
                        err.println("Unknown option for inspect: $arg")
                        printUsage(err)
                        return 2
                    }
                    positional.add(arg)
                }
            }
            i++
        }

        if (positional.size != 1) {
            err.println("Error: Usage: morph-cli inspect <path> [--json] [--pin <sha256>] [--allow-unsigned-bundle]")
            return 2
        }

        val targetPath = Path.of(positional[0]).toAbsolutePath().normalize()
        if (!Files.isRegularFile(targetPath)) {
            err.println("Error: File not found: $targetPath")
            return 1
        }

        return try {
            when (detectKind(targetPath)) {
                ArtifactKind.PATCH_BUNDLE -> inspectPatchBundle(targetPath, asJson, allowUnsignedBundle, pins)
                ArtifactKind.TARGET_APK -> inspectTargetApk(targetPath, asJson, pins)
            }
        } catch (e: SourceCertificatePinMismatchException) {
            err.println("Security Error: ${e.message}")
            1
        } catch (e: SecurityException) {
            err.println("Security Error: ${e.message}")
            1
        } catch (e: IllegalArgumentException) {
            err.println("Error: ${e.message}")
            2
        } catch (e: Exception) {
            err.println("Error: ${e.message ?: e::class.simpleName}")
            1
        }
    }

    private fun detectKind(path: Path): ArtifactKind {
        val lowerName = path.fileName.toString().lowercase()
        return when {
            lowerName.endsWith(".mrp") -> ArtifactKind.PATCH_BUNDLE
            lowerName.endsWith(".apk") -> ArtifactKind.TARGET_APK
            else -> ArtifactKind.PATCH_BUNDLE
        }
    }

    private fun inspectPatchBundle(
        path: Path,
        asJson: Boolean,
        allowUnsignedBundle: Boolean,
        pins: List<String>,
    ): Int {
        require(pins.isEmpty()) {
            "--pin is only applicable when inspecting a Target APK (.apk)"
        }

        val trustedKeys = keyringStoreProvider().list()
        val report = PatchBundleInspector.inspect(
            bundlePath = path,
            trustedKeys = trustedKeys,
            allowUnsignedDev = allowUnsignedBundle,
        )

        if (report.signatureStatus == BundleSignatureStatus.UNSIGNED_DEV_OVERRIDE) {
            err.println(
                "WARNING: Developer override --allow-unsigned-bundle is active! " +
                    "Accepting unsigned Patch Bundle '${path.fileName}' without Ed25519 signature verification. " +
                    "Never use unsigned bundles in production."
            )
        }

        if (asJson) {
            out.println(formatBundleJson(report))
        } else {
            out.print(formatBundleText(report))
        }
        return 0
    }

    private fun inspectTargetApk(
        path: Path,
        asJson: Boolean,
        pins: List<String>,
    ): Int {
        val report = TargetApkInspector.inspect(path)
        val matchedPin = if (pins.isNotEmpty()) {
            TargetApkInspector.verifySourceCertificatePin(report, pins)
        } else {
            null
        }

        if (asJson) {
            out.println(formatApkJson(report, pinChecked = pins.isNotEmpty(), matchedPinSha256 = matchedPin))
        } else {
            out.print(formatApkText(report, pinChecked = pins.isNotEmpty(), matchedPinSha256 = matchedPin))
        }
        return 0
    }

    private fun formatBundleText(report: PatchBundleInspectionReport): String {
        val m = report.manifest
        val sb = StringBuilder()
        sb.appendLine("Patch Bundle Inspection")
        sb.appendLine("=======================")
        sb.appendLine("Path             : ${report.bundlePath}")
        sb.appendLine("Signature Status : ${report.signatureStatus.name}")
        if (report.signerKeyId != null) {
            sb.appendLine("Signer Key ID    : ${report.signerKeyId}")
        }
        if (report.signerFingerprintSha256 != null) {
            sb.appendLine("Signer SHA-256   : ${report.signerFingerprintSha256}")
        }
        sb.appendLine("Archive SHA-256  : ${report.archiveDigestSha256}")
        sb.appendLine("Entries          : ${report.entryCount} (${report.totalCompressedBytes} -> ${report.totalUncompressedBytes} bytes)")
        sb.appendLine()
        sb.appendLine("Capability Manifest (schema v${m.schemaVersion})")
        sb.appendLine("  Bundle ID      : ${m.bundleId}")
        sb.appendLine("  Bundle Name    : ${m.bundleName}")
        sb.appendLine("  Version        : ${m.version}")
        sb.appendLine("  Max Added Cls  : ${m.capabilities.maxAddedClasses}")
        sb.appendLine("  Class Prefixes : ${if (m.capabilities.allowedClassPrefixes.isEmpty()) "(none)" else m.capabilities.allowedClassPrefixes.joinToString(", ")}")
        sb.appendLine("  Permissions    : ${if (m.capabilities.allowedPermissions.isEmpty()) "(none)" else m.capabilities.allowedPermissions.joinToString(", ")}")
        sb.appendLine("  Exported Comp. : ${if (m.capabilities.allowedExportedComponents.isEmpty()) "(none)" else m.capabilities.allowedExportedComponents.joinToString(", ")}")
        sb.appendLine("  Native Libs    : ${if (m.capabilities.allowedNativeLibraries.isEmpty()) "(none)" else m.capabilities.allowedNativeLibraries.joinToString(", ")}")
        sb.appendLine("  Network Hosts  : ${if (m.capabilities.allowedNetworkHosts.isEmpty()) "(none)" else m.capabilities.allowedNetworkHosts.joinToString(", ")}")
        sb.appendLine("  Runtime Ext.   : ${if (m.runtimeExtensions.isEmpty()) "(none)" else m.runtimeExtensions.joinToString(", ")}")
        if (m.targetPackages.isNotEmpty()) {
            sb.appendLine("  Target Packages:")
            for (tp in m.targetPackages) {
                val versions = if (tp.allowedVersions.isEmpty()) "*" else tp.allowedVersions.joinToString(", ")
                sb.appendLine("    - ${tp.packageName} (versions: $versions, pins: ${tp.sourceCertificatePins.size})")
            }
        }
        sb.appendLine("  Patches (${m.patches.size}):")
        for (p in m.patches) {
            sb.appendLine("    - ${p.id}: ${p.name}")
        }
        return sb.toString()
    }

    private fun formatBundleJson(report: PatchBundleInspectionReport): String {
        val m = report.manifest
        val targetPkgsJson = m.targetPackages.joinToString(",") { tp ->
            "{\"packageName\":\"${escapeJson(tp.packageName)}\"," +
                "\"allowedVersions\":${jsonStringArray(tp.allowedVersions)}," +
                "\"sourceCertificatePins\":${jsonStringArray(tp.sourceCertificatePins)}}"
        }
        val patchesJson = m.patches.joinToString(",") { p ->
            "{\"id\":\"${escapeJson(p.id)}\"," +
                "\"name\":\"${escapeJson(p.name)}\"," +
                "\"description\":\"${escapeJson(p.description)}\"," +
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
            "\"bundleId\":\"${escapeJson(m.bundleId)}\"," +
            "\"bundleName\":\"${escapeJson(m.bundleName)}\"," +
            "\"version\":\"${escapeJson(m.version)}\"," +
            "\"targetPackages\":[$targetPkgsJson]," +
            "\"capabilities\":$capJson," +
            "\"patches\":[$patchesJson]," +
            "\"runtimeExtensions\":${jsonStringArray(m.runtimeExtensions)}" +
            "}"

        return "{" +
            "\"kind\":\"patch-bundle\"," +
            "\"path\":\"${escapeJson(report.bundlePath.toString())}\"," +
            "\"signatureStatus\":\"${report.signatureStatus.name}\"," +
            "\"signerKeyId\":${jsonNullableString(report.signerKeyId)}," +
            "\"signerPublicKeyHex\":${jsonNullableString(report.signerPublicKeyHex)}," +
            "\"signerFingerprintSha256\":${jsonNullableString(report.signerFingerprintSha256)}," +
            "\"archiveDigestSha256\":\"${escapeJson(report.archiveDigestSha256)}\"," +
            "\"entryCount\":${report.entryCount}," +
            "\"totalCompressedBytes\":${report.totalCompressedBytes}," +
            "\"totalUncompressedBytes\":${report.totalUncompressedBytes}," +
            "\"manifest\":$manifestJson" +
            "}"
    }

    private fun formatApkText(
        report: TargetApkInspectionReport,
        pinChecked: Boolean,
        matchedPinSha256: String?,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Target APK Inspection")
        sb.appendLine("=====================")
        sb.appendLine("Path             : ${report.apkPath}")
        sb.appendLine("Package          : ${report.manifest.packageName ?: "(unknown)"}")
        sb.appendLine("Version Name     : ${report.manifest.versionName ?: "(unknown)"}")
        sb.appendLine("Version Code     : ${report.manifest.versionCode?.toString() ?: "(unknown)"}")
        sb.appendLine("SDK (min/target) : ${report.manifest.minSdkVersion ?: "?"}/${report.manifest.targetSdkVersion ?: "?"}")
        sb.appendLine("ABIs             : ${if (report.abis.isEmpty()) "(none / pure DEX)" else report.abis.joinToString(", ")}")
        sb.appendLine("Signature Valid  : ${report.signatureVerified}")
        sb.appendLine("Signing Schemes  : ${if (report.signatureSchemes.isEmpty()) "(none)" else report.signatureSchemes.joinToString(", ")}")
        sb.appendLine("Signer Certs (${report.signerCertificates.size}):")
        for (cert in report.signerCertificates) {
            sb.appendLine("  - sha256=${cert.sha256Hex}")
            sb.appendLine("    subject=${cert.subjectDn}")
        }
        if (pinChecked) {
            sb.appendLine("Certificate Pin  : MATCHED ($matchedPinSha256)")
        }
        return sb.toString()
    }

    private fun formatApkJson(
        report: TargetApkInspectionReport,
        pinChecked: Boolean,
        matchedPinSha256: String?,
    ): String {
        val certsJson = report.signerCertificates.joinToString(",") { cert ->
            "{\"subjectDn\":\"${escapeJson(cert.subjectDn)}\"," +
                "\"issuerDn\":\"${escapeJson(cert.issuerDn)}\"," +
                "\"sha256Hex\":\"${escapeJson(cert.sha256Hex)}\"," +
                "\"serialNumberHex\":\"${escapeJson(cert.serialNumberHex)}\"}"
        }
        return "{" +
            "\"kind\":\"target-apk\"," +
            "\"path\":\"${escapeJson(report.apkPath.toString())}\"," +
            "\"packageName\":${jsonNullableString(report.manifest.packageName)}," +
            "\"versionName\":${jsonNullableString(report.manifest.versionName)}," +
            "\"versionCode\":${report.manifest.versionCode ?: "null"}," +
            "\"minSdkVersion\":${report.manifest.minSdkVersion ?: "null"}," +
            "\"targetSdkVersion\":${report.manifest.targetSdkVersion ?: "null"}," +
            "\"abis\":${jsonStringArray(report.abis)}," +
            "\"signatureVerified\":${report.signatureVerified}," +
            "\"signatureSchemes\":${jsonStringArray(report.signatureSchemes)}," +
            "\"signerCertificates\":[$certsJson]," +
            "\"pinChecked\":$pinChecked," +
            "\"pinMatched\":${matchedPinSha256 != null}," +
            "\"matchedPinSha256\":${jsonNullableString(matchedPinSha256)}" +
            "}"
    }

    private fun jsonNullableString(value: String?): String =
        if (value == null) "null" else "\"${escapeJson(value)}\""

    private fun jsonStringArray(items: List<String>): String =
        items.joinToString(",", prefix = "[", postfix = "]") { "\"${escapeJson(it)}\"" }

    private fun printUsage(stream: PrintStream = out) {
        stream.println("Usage: morph-cli inspect <path> [options]")
        stream.println()
        stream.println("Inspect a Target APK (.apk) or Patch Bundle (.mrp) without executing any Patch code.")
        stream.println()
        stream.println("Options:")
        stream.println("  --json                   Print machine-readable JSON output")
        stream.println("  --pin <sha256>           Verify Target APK signer against Source Certificate Pin (repeatable)")
        stream.println("  --allow-unsigned-bundle  Developer override: allow inspecting an unsigned .mrp (prints warning to stderr)")
    }
}
