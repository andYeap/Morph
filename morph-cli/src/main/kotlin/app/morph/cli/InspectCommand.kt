package app.morph.cli

import app.morph.patcher.bundle.CapabilityManifestParser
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
    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage()
            return 0
        }

        return runCommand(err, ::printUsage) { inspect(Args(args)) }
    }

    private fun inspect(args: Args): Int {
        var asJson = false
        var allowUnsignedBundle = false
        val pins = mutableListOf<String>()
        val positional = mutableListOf<String>()

        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--json" -> asJson = true
                "--allow-unsigned-bundle" -> allowUnsignedBundle = true
                "--pin" -> pins += CapabilityManifestParser.normalizeSha256Pin(args.value(arg))
                else -> {
                    if (arg.startsWith("-")) throw UsageException("Unknown option for inspect: $arg")
                    positional += arg
                }
            }
        }
        if (positional.size != 1) throw UsageException("inspect takes exactly one path")

        val targetPath = Path.of(positional[0]).toAbsolutePath().normalize()
        if (!Files.isRegularFile(targetPath)) {
            err.line("Error: File not found: $targetPath")
            return 1
        }

        // File yang tidak bernama .apk wajib lewat gerbang Patch Bundle.
        return if (targetPath.fileName.toString().lowercase().endsWith(".apk")) {
            inspectTargetApk(targetPath, asJson, pins)
        } else {
            inspectPatchBundle(targetPath, asJson, allowUnsignedBundle, pins)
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
            err.line(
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
