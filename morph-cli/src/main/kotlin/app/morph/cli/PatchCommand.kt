package app.morph.cli

import app.morph.patcher.engine.PatchSessionRequest
import app.morph.patcher.engine.PatchSessionResult
import app.morph.patcher.engine.PatcherSession
import app.morph.patcher.engine.UnauditedGate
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
        val options = try {
            parse(args)
        } catch (e: IllegalArgumentException) {
            err.println("Error: ${e.message}")
            printUsage(err)
            return 2
        }

        return try {
            val result = runSession(options)
            if (options.asJson) out.println(formatJson(result)) else out.print(formatText(result))
            0
        } catch (e: SecurityException) {
            err.println("Security Error: ${printable(e.message.orEmpty())}")
            1
        } catch (e: Exception) {
            err.println("Error: ${printable(e.message ?: e.javaClass.simpleName)}")
            1
        }
    }

    private fun parse(args: List<String>): Options {
        val options = Options()
        var i = 0
        while (i < args.size) {
            val consumed = options.passphrase.tryConsume(args, i)
            if (consumed > 0) {
                i += consumed
                continue
            }
            val arg = args[i]
            fun value(): String {
                i++
                return requireNotNull(args.getOrNull(i)?.takeUnless { it.startsWith("--") }) { "$arg requires a value" }
            }
            when (arg) {
                "--bundle" -> options.bundle = Path.of(value())
                "--output", "-o" -> options.output = Path.of(value())
                "--audit-report" -> options.auditReport = Path.of(value())
                "--pin" -> options.pins += value()
                "--allow-unsigned-bundle" -> options.allowUnsignedBundle = true
                "--json" -> options.asJson = true
                else -> {
                    require(!arg.startsWith("-")) { "Unknown option for patch: $arg" }
                    require(options.target == null) { "Only one Target APK can be patched at a time" }
                    options.target = Path.of(arg)
                }
            }
            i++
        }
        requireNotNull(options.target) { "Missing Target APK path" }
        requireNotNull(options.bundle) { "Missing --bundle <mrp>" }
        requireNotNull(options.output) { "Missing --output <apk>" }
        return options
    }

    private fun runSession(options: Options): PatchSessionResult {
        if (options.allowUnsignedBundle) {
            err.println(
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

        val result = PatcherSession(securityAuditGate = UnauditedGate).execute(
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
        if (result.auditStatus == UnauditedGate.STATUS) {
            err.println(
                "WARNING: The Security Audit gate is not available in this build. The Patched APK is signed " +
                    "but marked ${UnauditedGate.STATUS}, and `morph-cli verify` will report it as invalid."
            )
        }
        return result
    }

    private fun formatText(r: PatchSessionResult): String = buildString {
        appendLine("Patched APK")
        appendLine("===========")
        appendLine("Output           : ${r.outputApk}")
        appendLine("APK SHA-256      : ${r.apkSha256}")
        appendLine("Signer SHA-256   : ${r.signerCertificateSha256}")
        appendLine("Package          : ${r.targetPackage}")
        appendLine("Certificate Pin  : MATCHED (${r.matchedSourcePinSha256})")
        appendLine("Merged splits    : ${r.mergedSplitCount}")
        appendLine("Unsigned bundle  : ${r.unsignedBundle}")
        appendLine("Security Audit   : ${r.auditStatus}")
        appendLine("Audit report     : ${r.sidecarAuditReportPath}")
        appendLine("Patches          : ${r.appliedPatches.joinToString(", ")}")
        appendLine("Runtime Ext.     : ${r.runtimeExtensionsMerged.joinToString(", ").ifEmpty { "(none)" }}")
        appendLine("Modified classes : ${r.dexChanges.modifiedClasses.size}")
        appendLine("Replaced classes : ${r.dexChanges.replacedClasses.size}")
        appendLine("Added classes    : ${r.dexChanges.addedClasses.size}")
        appendLine(".so aligned 16K  : ${r.repackSummary.soAlignedCount}")
        for (line in r.logs) appendLine("  [patch] ${printable(line)}")
    }

    private fun formatJson(r: PatchSessionResult): String {
        fun string(value: String) = "\"${escapeJson(printable(value))}\""
        fun array(items: List<String>) = items.joinToString(",", "[", "]", transform = ::string)
        return "{" +
            "\"outputApk\":${string(r.outputApk.toString())}," +
            "\"apkSha256\":${string(r.apkSha256)}," +
            "\"signerCertificateSha256\":${string(r.signerCertificateSha256)}," +
            "\"targetPackage\":${string(r.targetPackage)}," +
            "\"matchedPinSha256\":${string(r.matchedSourcePinSha256)}," +
            "\"mergedSplitCount\":${r.mergedSplitCount}," +
            "\"unsigned\":${r.unsignedBundle}," +
            "\"auditStatus\":${string(r.auditStatus)}," +
            "\"auditReport\":${r.sidecarAuditReportPath?.let { string(it.toString()) } ?: "null"}," +
            "\"appliedPatches\":${array(r.appliedPatches)}," +
            "\"runtimeExtensions\":${array(r.runtimeExtensionsMerged)}," +
            "\"modifiedClasses\":${array(r.dexChanges.modifiedClasses)}," +
            "\"replacedClasses\":${array(r.dexChanges.replacedClasses)}," +
            "\"addedClasses\":${array(r.dexChanges.addedClasses)}," +
            "\"resourcesModified\":${r.resourcesModified}," +
            "\"manifestModified\":${r.manifestModified}," +
            "\"soAlignedCount\":${r.repackSummary.soAlignedCount}," +
            "\"logs\":${array(r.logs)}" +
            "}"
    }

    /** Patch code controls log lines and error text, so control characters must not reach a terminal. */
    private fun printable(text: String): String = text.map { if (it.isISOControl()) '?' else it }.joinToString("")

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
