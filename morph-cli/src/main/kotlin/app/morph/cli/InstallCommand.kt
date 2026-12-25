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
        val options = try {
            parse(args)
        } catch (e: IllegalArgumentException) {
            err.println("Error: ${e.message}")
            printUsage(err)
            return 2
        }
        return try {
            install(options)
        } catch (e: Exception) {
            err.println("Error: ${printable(e.message ?: e.javaClass.simpleName)}")
            1
        }
    }

    private fun parse(args: List<String>): Options {
        var apk: Path? = null
        var auditReport: Path? = null
        var serial: String? = null
        var i = 0
        while (i < args.size) {
            val arg = args[i]
            fun value(): String {
                i++
                return requireNotNull(args.getOrNull(i)?.takeUnless { it.startsWith("-") }) { "$arg requires a value" }
            }
            when (arg) {
                "--audit-report" -> auditReport = Path.of(value())
                "--serial", "-s" -> serial = value()
                else -> {
                    require(!arg.startsWith("-")) { "Unknown option for install: $arg" }
                    require(apk == null) { "Only one APK can be installed at a time" }
                    apk = Path.of(arg)
                }
            }
            i++
        }
        return Options(requireNotNull(apk) { "Missing APK path" }, auditReport, serial)
    }

    private fun install(options: Options): Int {
        require(Files.isRegularFile(options.apk)) { "APK file not found: ${options.apk}" }
        val workDir = Files.createTempDirectory("morph-install-")
        try {
            // adb must receive exactly the bytes that were verified.
            val apk = Files.copy(options.apk, workDir.resolve("patched.apk"))
            // A sidecar report is not signed, so it is checked in addition to the signed report inside the
            // APK and never instead of it.
            val verifier = verifierProvider()
            val report = verifier.verify(apkPath = apk)
            val sidecarErrors = options.auditReport
                ?.let { verifier.verify(apkPath = apk, auditReportPath = it).errors }.orEmpty()
            val errors = (report.errors + sidecarErrors).distinct()
            if (!report.valid || errors.isNotEmpty()) {
                err.println("Security Error: verification failed, nothing was sent to the device")
                for (error in errors) err.println("  - ${printable(error)}")
                return 1
            }
            out.println("Verified      : APK SHA-256 ${report.apkSha256}, Security Audit PASSED")

            val env = envProvider()
            val port = Adb.serverPort(env)
            val listening = Adb.isServerListening(port)
            val adb = Adb.locate(env)
            if (adb == null) {
                val server = if (listening) "a server is listening on 127.0.0.1:$port, but " else ""
                err.println("Error: ${server}the adb binary was not found on PATH or under ANDROID_HOME/platform-tools")
                return 1
            }
            out.println("adb           : $adb")
            out.println("adb server    : 127.0.0.1:$port ${if (listening) "listening" else "not running, adb starts it"}")

            val target = options.serial?.let { listOf("-s", it) }.orEmpty()
            val result = Adb.run(adb, target + listOf("install", "-r", apk.toString()), env)
            val output = result.output.lines().filter { it.isNotBlank() }
            // Old adb releases exit 0 after "Failure [...]", so the exit code alone is not enough.
            if (result.exitCode != 0 || output.none { it.trim() == "Success" }) {
                err.println("Error: adb install failed (exit ${result.exitCode})")
                output.forEach { err.println("  ${printable(it)}") }
                return 1
            }
            out.println("Installed     : ${options.apk}")
            return 0
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun printable(text: String): String = text.map { if (it.isISOControl()) '?' else it }.joinToString("")

    private fun printUsage(stream: PrintStream) {
        stream.println("Usage: morph-cli install <patched.apk> [--serial <device>] [--audit-report <path>]")
        stream.println()
        stream.println("The APK is verified (v2/v3 signature, 16 KiB alignment, Security Audit) before adb runs.")
    }
}
