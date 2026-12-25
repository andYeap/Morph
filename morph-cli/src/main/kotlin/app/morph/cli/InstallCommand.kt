package app.morph.cli

import app.morph.patcher.adb.Adb
import app.morph.patcher.verify.PatchedApkVerifier
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path

/** Verifies a Patched APK and only then hands it to the `adb` binary. */
internal class InstallCommand(
    private val verifierProvider: () -> PatchedApkVerifier,
    private val envProvider: () -> Map<String, String>,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    private class Options(val apk: Path, val auditReport: Path?, val serial: String?)

    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage(out)
            return 0
        }
        return runCommand(err, ::printUsage) { install(parse(Args(args))) }
    }

    private fun parse(args: Args): Options {
        var apk: Path? = null
        var auditReport: Path? = null
        var serial: String? = null
        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--audit-report" -> auditReport = Path.of(args.value(arg))
                "--serial", "-s" -> serial = args.value(arg)
                else -> {
                    if (arg.startsWith("-")) throw UsageException("Unknown option for install: $arg")
                    if (apk != null) throw UsageException("Only one APK can be installed at a time")
                    apk = Path.of(arg)
                }
            }
        }
        return Options(apk ?: throw UsageException("Missing APK path"), auditReport, serial)
    }

    private fun install(options: Options): Int {
        if (!Files.isRegularFile(options.apk)) {
            err.line("Error: APK file not found: ${options.apk}")
            return 1
        }
        val workDir = Files.createTempDirectory("morph-install-")
        try {
            // adb must receive exactly the bytes that were verified.
            val apk = Files.copy(options.apk, workDir.resolve("patched.apk"))
            val report = verifierProvider().verify(apkPath = apk, auditReportPath = options.auditReport)
            if (!report.valid) {
                err.line("Security Error: verification failed, nothing was sent to the device")
                for (error in report.errors) err.line("  - $error")
                return 1
            }
            out.line("Verified      : APK SHA-256 ${report.apkSha256}, Security Audit PASSED")

            val env = envProvider()
            val port = Adb.serverPort(env)
            val listening = Adb.isServerListening(port)
            val adb = Adb.locate(env)
            if (adb == null) {
                val server = if (listening) "a server is listening on 127.0.0.1:$port, but " else ""
                err.line("Error: ${server}the adb binary was ${Adb.NOT_FOUND}")
                return 1
            }
            out.line("adb           : $adb")
            out.line("adb server    : 127.0.0.1:$port ${if (listening) "listening" else "not running, adb starts it"}")

            val target = options.serial?.let { listOf("-s", it) }.orEmpty()
            val result = Adb.run(adb, target + listOf("install", "-r", apk.toString()), env)
            val output = result.output.lines().filter { it.isNotBlank() }
            // Old adb releases exit 0 after "Failure [...]", so the exit code alone is not enough.
            if (result.exitCode != 0 || output.none { it.trim() == "Success" }) {
                err.line("Error: adb install failed (exit ${result.exitCode})")
                output.forEach { err.line("  $it") }
                return 1
            }
            out.line("Installed     : ${options.apk}")
            return 0
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun printUsage(stream: PrintStream) {
        stream.println("Usage: morph-cli install <patched.apk> [--serial <device>] [--audit-report <path>]")
        stream.println()
        stream.println("The APK is verified (v2/v3 signature, 16 KiB alignment, Security Audit) before adb runs.")
    }
}
