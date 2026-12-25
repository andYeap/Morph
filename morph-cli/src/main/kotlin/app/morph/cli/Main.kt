package app.morph.cli

import app.morph.patcher.bundle.jsonString
import app.morph.patcher.config.MorphPaths
import app.morph.patcher.doctor.CheckStatus
import app.morph.patcher.doctor.DoctorEnvironment
import app.morph.patcher.doctor.DoctorReport
import app.morph.patcher.doctor.DoctorService
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.verify.PatchedApkVerifier
import java.io.InputStream
import java.io.PrintStream
import kotlin.system.exitProcess

class MorphCli(
    private val doctorService: DoctorService = DoctorService(),
    private val environmentProvider: () -> DoctorEnvironment = { DoctorEnvironment.system() },
    private val keyringStoreProvider: () -> TrustedKeyringStore = {
        TrustedKeyringStore(configDir = MorphPaths.resolveConfigDir())
    },
    private val keystoreVaultProvider: () -> DeviceKeystoreVault = {
        DeviceKeystoreVault(dataDir = MorphPaths.resolveDataDir())
    },
    private val apkVerifierProvider: () -> PatchedApkVerifier = { PatchedApkVerifier(keystoreVaultProvider()) },
    private val envProvider: () -> Map<String, String> = { System.getenv() },
    private val stdin: InputStream = System.`in`,
    private val out: PrintStream = System.out,
    private val err: PrintStream = System.err,
) {
    companion object {
        const val CLI_VERSION: String = "0.1.0"
    }

    fun execute(args: Array<String>): Int {
        if (args.isEmpty()) {
            printUsage()
            return 0
        }

        return when (val command = args[0]) {
            "doctor" -> runDoctor(args.drop(1))
            "keyring" -> KeyringCommands(keyringStoreProvider, out, err).execute(args.drop(1))
            "keystore" -> KeystoreCommands(keystoreVaultProvider, envProvider, stdin, out, err).execute(args.drop(1))
            "verify" -> VerifyCommand(apkVerifierProvider, out, err).execute(args.drop(1))
            "patch" -> PatchCommand(keyringStoreProvider, keystoreVaultProvider, envProvider, stdin, out, err).execute(args.drop(1))
            "install" -> InstallCommand(apkVerifierProvider, envProvider, out, err).execute(args.drop(1))
            "inspect" -> InspectCommand(keyringStoreProvider, out, err).execute(args.drop(1))
            "-h", "--help", "help" -> {
                printUsage()
                0
            }
            "-V", "--version", "version" -> {
                out.println("morph-cli $CLI_VERSION")
                0
            }
            else -> {
                err.line("Unknown command: $command")
                printUsage(err)
                2
            }
        }
    }

    private fun runDoctor(flags: List<String>): Int {
        val asJson = flags.contains("--json")
        val unknownFlags = flags.filterNot { it == "--json" }
        if (unknownFlags.isNotEmpty()) {
            err.line("Unknown option(s) for doctor: ${unknownFlags.joinToString(", ")}")
            return 2
        }

        val report = doctorService.runDiagnostics(environmentProvider())
        if (asJson) {
            out.println(formatJson(report))
        } else {
            out.print(formatText(report))
        }
        return if (report.isHealthy) 0 else 1
    }

    private fun formatText(report: DoctorReport): String {
        val sb = StringBuilder()
        sb.line("Morph Doctor (offline)")
        sb.line("======================")
        for (check in report.checks) {
            val tag = when (check.status) {
                CheckStatus.PASS -> "PASS"
                CheckStatus.WARN -> "WARN"
                CheckStatus.FAIL -> "FAIL"
            }
            sb.line("[$tag] ${check.label}: ${check.summary}")
        }
        sb.line("----------------------")
        sb.line("Status: ${if (report.isHealthy) "HEALTHY" else "UNHEALTHY"}")
        return sb.toString()
    }

    private fun formatJson(report: DoctorReport): String {
        val checksJson = report.checks.joinToString(",") { check ->
            val detailsJson = check.details.entries.joinToString(",") { (k, v) ->
                "${jsonString(k)}:${jsonString(v)}"
            }
            "{\"id\":${jsonString(check.id)}," +
                "\"label\":${jsonString(check.label)}," +
                "\"status\":\"${check.status.name}\"," +
                "\"summary\":${jsonString(check.summary)}," +
                "\"details\":{$detailsJson}}"
        }
        return "{\"healthy\":${report.isHealthy},\"checks\":[$checksJson]}"
    }

    private fun printUsage(stream: PrintStream = out) {
        stream.println("Usage: morph-cli <command> [options]")
        stream.println()
        stream.println("Commands:")
        stream.println("  doctor [--json]                              Verify Native Core, 64-bit ABI, JVM, ADB, XDG dirs, and lockfiles offline")
        stream.println("  keyring <keygen|add|list|remove> [options]   Manage Trusted Keyring Ed25519 public keys")
        stream.println("  keystore <init|info|export|verify> [options] Manage encrypted Device Keystore Vault")
        stream.println("  verify <apk> [--json] [--audit-report <p>]   Verify APK v2/v3 signature, 16 KiB .so alignment, and Security Audit")
        stream.println("  inspect <path> [options]                     Inspect Target APK or Patch Bundle (.mrp) safely without executing patches")
        stream.println("  patch <target> --bundle <mrp> --output <apk> Run a Patch Bundle in the sandbox, then align and sign v2/v3")
        stream.println("  install <apk> [--serial <s>] [--audit-report <p>]  Verify, then install the Patched APK with adb")
        stream.println("  version                                      Print CLI version")
        stream.println("  help                                         Show this message")
    }
}

fun main(args: Array<String>) {
    exitProcess(MorphCli().execute(args))
}
