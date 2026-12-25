package app.morph.cli

import app.morph.patcher.doctor.CheckStatus
import app.morph.patcher.doctor.DoctorEnvironment
import app.morph.patcher.doctor.DoctorReport
import app.morph.patcher.doctor.DoctorService
import java.io.PrintStream
import kotlin.system.exitProcess

class MorphCli(
    private val doctorService: DoctorService = DoctorService(),
    private val environmentProvider: () -> DoctorEnvironment = { DoctorEnvironment.system() },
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
            "-h", "--help", "help" -> {
                printUsage()
                0
            }
            "-V", "--version", "version" -> {
                out.println("morph-cli $CLI_VERSION")
                0
            }
            else -> {
                err.println("Unknown command: $command")
                printUsage(err)
                2
            }
        }
    }

    private fun runDoctor(flags: List<String>): Int {
        val asJson = flags.contains("--json")
        val unknownFlags = flags.filterNot { it == "--json" }
        if (unknownFlags.isNotEmpty()) {
            err.println("Unknown option(s) for doctor: ${unknownFlags.joinToString(", ")}")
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
        sb.appendLine("Morph Doctor (offline)")
        sb.appendLine("======================")
        for (check in report.checks) {
            val tag = when (check.status) {
                CheckStatus.PASS -> "PASS"
                CheckStatus.WARN -> "WARN"
                CheckStatus.FAIL -> "FAIL"
            }
            sb.appendLine("[$tag] ${check.label}: ${check.summary}")
        }
        sb.appendLine("----------------------")
        sb.appendLine("Status: ${if (report.isHealthy) "HEALTHY" else "UNHEALTHY"}")
        return sb.toString()
    }

    private fun formatJson(report: DoctorReport): String {
        val checksJson = report.checks.joinToString(",") { check ->
            val detailsJson = check.details.entries.joinToString(",") { (k, v) ->
                "\"${escapeJson(k)}\":\"${escapeJson(v)}\""
            }
            "{\"id\":\"${escapeJson(check.id)}\"," +
                "\"label\":\"${escapeJson(check.label)}\"," +
                "\"status\":\"${check.status.name}\"," +
                "\"summary\":\"${escapeJson(check.summary)}\"," +
                "\"details\":{$detailsJson}}"
        }
        return "{\"healthy\":${report.isHealthy},\"checks\":[$checksJson]}"
    }

    private fun escapeJson(value: String): String {
        return buildString(value.length) {
            for (ch in value) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(ch)
                }
            }
        }
    }

    private fun printUsage(stream: PrintStream = out) {
        stream.println("Usage: morph-cli <command> [options]")
        stream.println()
        stream.println("Commands:")
        stream.println("  doctor [--json]   Verify Native Core, 64-bit ABI, JVM, ADB, XDG dirs, and lockfiles offline")
        stream.println("  version           Print CLI version")
        stream.println("  help              Show this message")
    }
}

fun main(args: Array<String>) {
    exitProcess(MorphCli().execute(args))
}
