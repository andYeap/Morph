package app.morph.cli

import app.morph.patcher.bundle.jsonStringOrNull
import app.morph.patcher.bundle.jsonStringArray
import app.morph.patcher.bundle.jsonString
import app.morph.patcher.engine.PatchSessionRequest
import app.morph.patcher.engine.PatchSessionResult
import app.morph.patcher.engine.PatcherSession
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.DeviceKeystoreVault
import java.io.InputStream
import java.io.PrintStream
import java.nio.file.Path

internal class PatchCommand(
    private val keyringStoreProvider: () -> TrustedKeyringStore,
    private val vaultProvider: () -> DeviceKeystoreVault,
    private val envProvider: () -> Map<String, String>,
    private val stdin: InputStream,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    private class Options {
        var target: Path? = null
        var bundle: Path? = null
        var output: Path? = null
        var auditReport: Path? = null
        val pins = mutableListOf<String>()
        var allowUnsignedBundle = false
        var asJson = false
        val passphrase = PassphraseOptions()
    }

    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage(out)
            return 0
        }
        return runCommand(err, ::printUsage) {
            val options = parse(Args(args))
            val result = runSession(options)
            if (options.asJson) out.println(formatJson(result)) else out.print(formatText(result))
            0
        }
    }

    private fun parse(args: Args): Options {
        val options = Options()
        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--bundle" -> options.bundle = Path.of(args.value(arg))
                "--output", "-o" -> options.output = Path.of(args.value(arg))
                "--audit-report" -> options.auditReport = Path.of(args.value(arg))
                "--pin" -> options.pins += args.value(arg)
                "--allow-unsigned-bundle" -> options.allowUnsignedBundle = true
                "--json" -> options.asJson = true
                else -> if (!options.passphrase.tryConsume(arg, args)) {
                    if (arg.startsWith("-")) throw UsageException("Unknown option for patch: $arg")
                    if (options.target != null) throw UsageException("Only one Target APK can be patched at a time")
                    options.target = Path.of(arg)
                }
            }
        }
        if (options.target == null) throw UsageException("Missing Target APK path")
        if (options.bundle == null) throw UsageException("Missing --bundle <mrp>")
        if (options.output == null) throw UsageException("Missing --output <apk>")
        return options
    }

    private fun runSession(options: Options): PatchSessionResult {
        if (options.allowUnsignedBundle) {
            err.line(
                "WARNING: Developer override --allow-unsigned-bundle is active! An unsigned Patch Bundle " +
                    "will be executed without Ed25519 verification. Never use unsigned bundles in production."
            )
        }
        val output = options.output!!
        val passphrase = resolvePassphrase(options.passphrase, required = true, envProvider, stdin)!!
        val keyMaterial = try {
            vaultProvider().loadKeyMaterial(passphrase = passphrase)
        } finally {
            passphrase.fill('\u0000')
        }

        return PatcherSession().execute(
            PatchSessionRequest(
                targetApkPath = options.target!!,
                bundlePath = options.bundle!!,
                outputApkPath = output,
                trustedKeys = keyringStoreProvider().list(),
                keyMaterial = keyMaterial,
                explicitPins = options.pins,
                allowUnsignedBundle = options.allowUnsignedBundle,
                auditSidecarOutput = options.auditReport ?: output.resolveSibling("${output.fileName}.audit.json"),
            )
        )
    }

    private fun formatText(r: PatchSessionResult): String = buildString {
        line("Patched APK")
        line("===========")
        line("Output           : ${r.outputApk}")
        line("APK SHA-256      : ${r.apkSha256}")
        line("Signer SHA-256   : ${r.signerCertificateSha256}")
        line("Package          : ${r.targetPackage}")
        line("Certificate Pin  : MATCHED (${r.matchedSourcePinSha256})")
        line("Merged splits    : ${r.mergedSplitCount}")
        line("Unsigned bundle  : ${r.unsignedBundle}")
        line("Security Audit   : ${r.auditStatus.name}")
        line("Audit report     : ${r.sidecarAuditReportPath}")
        line("Patches          : ${r.appliedPatches.joinToString(", ")}")
        line("Runtime Ext.     : ${r.runtimeExtensionsMerged.joinToString(", ").ifEmpty { "(none)" }}")
        line("Modified classes : ${r.dexChanges.modifiedClasses.size}")
        line("Replaced classes : ${r.dexChanges.replacedClasses.size}")
        line("Added classes    : ${r.dexChanges.addedClasses.size}")
        line(".so aligned 16K  : ${r.repackSummary.soAlignedCount}")
        for (summary in r.auditReport.summaryLines()) line(summary)
        for (log in r.logs) line("  [patch] $log")
    }

    private fun formatJson(r: PatchSessionResult): String = "{" +
        "\"outputApk\":${jsonString(r.outputApk.toString())}," +
        "\"apkSha256\":${jsonString(r.apkSha256)}," +
        "\"signerCertificateSha256\":${jsonString(r.signerCertificateSha256)}," +
        "\"targetPackage\":${jsonString(r.targetPackage)}," +
        "\"matchedPinSha256\":${jsonString(r.matchedSourcePinSha256)}," +
        "\"mergedSplitCount\":${r.mergedSplitCount}," +
        "\"unsigned\":${r.unsignedBundle}," +
        "\"auditStatus\":${jsonString(r.auditStatus.name)}," +
        "\"audit\":${r.auditReport.toJson()}," +
        "\"auditReport\":${jsonStringOrNull(r.sidecarAuditReportPath?.toString())}," +
        "\"appliedPatches\":${jsonStringArray(r.appliedPatches)}," +
        "\"runtimeExtensions\":${jsonStringArray(r.runtimeExtensionsMerged)}," +
        "\"modifiedClasses\":${jsonStringArray(r.dexChanges.modifiedClasses)}," +
        "\"replacedClasses\":${jsonStringArray(r.dexChanges.replacedClasses)}," +
        "\"addedClasses\":${jsonStringArray(r.dexChanges.addedClasses)}," +
        "\"resourcesModified\":${r.resourcesModified}," +
        "\"manifestModified\":${r.manifestModified}," +
        "\"soAlignedCount\":${r.repackSummary.soAlignedCount}," +
        "\"logs\":${jsonStringArray(r.logs)}" +
        "}"

    private fun printUsage(stream: PrintStream) {
        stream.println("Usage: morph-cli patch <target.apk|.apks|.apkm|.xapk> --bundle <mrp> --output <apk> [options]")
        stream.println()
        stream.println("Options:")
        stream.println("  --pin <sha256>           Source Certificate Pin; required when the bundle declares none (repeatable)")
        stream.println("  --audit-report <path>    Audit report JSON (default: <output>.audit.json)")
        stream.println("  --allow-unsigned-bundle  Developer override: run an unsigned .mrp (recorded as unsigned=true)")
        stream.println("  --passphrase[-env|-file|-stdin]  Device Keystore Vault passphrase (default env: $DEFAULT_PASSPHRASE_ENV)")
        stream.println("  --json                   Print machine-readable JSON output")
    }
}
