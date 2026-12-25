package app.morph.cli

import app.morph.patcher.verify.PatchedApkVerificationReport
import app.morph.patcher.verify.PatchedApkVerifier
import java.io.PrintStream
import java.nio.file.Path

internal class VerifyCommand(
    private val verifierProvider: () -> PatchedApkVerifier = { PatchedApkVerifier() },
    private val out: PrintStream,
    private val err: PrintStream,
) {
    fun execute(args: List<String>): Int {
        var asJson = false
        var auditReportPath: Path? = null
        val positional = mutableListOf<String>()

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--json" -> asJson = true
                "--audit-report" -> {
                    val value = args.getOrNull(i + 1)
                    if (value == null || value.startsWith("-")) {
                        err.println("Missing value for --audit-report")
                        return 2
                    }
                    auditReportPath = Path.of(value)
                    i++
                }
                "-h", "--help", "help" -> {
                    printUsage(out)
                    return 0
                }
                else -> {
                    if (arg.startsWith("-")) {
                        err.println("Unknown option for verify: $arg")
                        printUsage(err)
                        return 2
                    }
                    positional += arg
                }
            }
            i++
        }

        if (positional.size != 1) {
            err.println("Usage: morph-cli verify <apk> [--json] [--audit-report <path>]")
            return 2
        }

        val apkPath = Path.of(positional[0])
        val report = try {
            verifierProvider().verify(
                apkPath = apkPath,
                auditReportPath = auditReportPath,
                requireAuditReport = true,
            )
        } catch (e: Exception) {
            if (asJson) {
                out.println("{\"valid\":false,\"error\":\"${escapeJson(e.message ?: e.javaClass.simpleName)}\"}")
            } else {
                err.println("Verification error: ${e.message ?: e.javaClass.simpleName}")
            }
            return 1
        }

        if (asJson) {
            out.println(formatJson(report))
        } else {
            out.print(formatText(report))
        }
        return if (report.valid) 0 else 1
    }

    private fun formatText(report: PatchedApkVerificationReport): String = buildString {
        appendLine("Morph Patched APK Verification")
        appendLine("==============================")
        appendLine("APK:       ${report.apkPath}")
        appendLine("SHA-256:   ${report.apkSha256}")
        appendLine(
            "Signature: ${if (report.signature.verified) "PASS" else "FAIL"} " +
                "(v2=${report.signature.v2Verified}, v3=${report.signature.v3Verified})"
        )
        for (cert in report.signature.signerCertificatesSha256) {
            appendLine("  Signer:  $cert")
        }
        appendLine(
            "Alignment: ${if (report.alignment.aligned) "PASS" else "FAIL"} " +
                "(.so=${report.alignment.soEntries.size}, stored=${report.alignment.uncompressedEntries})"
        )
        for (so in report.alignment.soEntries) {
            appendLine(
                "  .so:     ${so.name} offset=${so.dataOffset} stored=${so.stored} aligned16k=${so.aligned16k}"
            )
        }
        appendLine(
            "Audit:     ${if (report.auditReport.valid) "PASS" else "FAIL"} " +
                "(present=${report.auditReport.present}, source=${report.auditReport.source ?: "none"})"
        )
        report.auditReport.metadata?.let { meta ->
            appendLine("  Package: ${meta.targetPackage} status=${meta.status} unsigned=${meta.unsignedBundle}")
            for (line in meta.report?.summaryLines().orEmpty()) {
                appendLine("  " + line.map { if (it.isISOControl()) '?' else it }.joinToString(""))
            }
        }
        if (report.errors.isNotEmpty()) {
            appendLine("Errors:")
            for (error in report.errors) {
                appendLine("  - $error")
            }
        }
        appendLine("------------------------------")
        appendLine("Status:    ${if (report.valid) "VALID" else "INVALID"}")
    }

    private fun formatJson(report: PatchedApkVerificationReport): String {
        val certsJson = report.signature.signerCertificatesSha256.joinToString(",") {
            "\"${escapeJson(it)}\""
        }
        val soJson = report.alignment.soEntries.joinToString(",") { so ->
            "{\"name\":\"${escapeJson(so.name)}\"," +
                "\"dataOffset\":${so.dataOffset}," +
                "\"sizeBytes\":${so.sizeBytes}," +
                "\"stored\":${so.stored}," +
                "\"aligned16k\":${so.aligned16k}}"
        }
        val violJson = report.alignment.violations.joinToString(",") {
            "\"${escapeJson(it)}\""
        }
        val errorsJson = report.errors.joinToString(",") {
            "\"${escapeJson(it)}\""
        }
        val meta = report.auditReport.metadata
        val auditJson = buildString {
            append("{\"present\":${report.auditReport.present},")
            append("\"valid\":${report.auditReport.valid},")
            append("\"source\":${report.auditReport.source?.let { "\"${escapeJson(it)}\"" } ?: "null"}")
            if (meta != null) {
                append(",\"status\":\"${escapeJson(meta.status)}\"")
                append(",\"targetPackage\":\"${escapeJson(meta.targetPackage)}\"")
                append(",\"unsigned\":${meta.unsignedBundle}")
                meta.report?.let { append(",\"report\":${it.toJson()}") }
            }
            append("}")
        }

        return "{\"valid\":${report.valid}," +
            "\"apkPath\":\"${escapeJson(report.apkPath.toString())}\"," +
            "\"apkSha256\":\"${escapeJson(report.apkSha256)}\"," +
            "\"signature\":{" +
            "\"verified\":${report.signature.verified}," +
            "\"v1Verified\":${report.signature.v1Verified}," +
            "\"v2Verified\":${report.signature.v2Verified}," +
            "\"v3Verified\":${report.signature.v3Verified}," +
            "\"signerCertificatesSha256\":[$certsJson]," +
            "\"publicTestKeyRejected\":${report.signature.publicTestKeyRejected}" +
            "}," +
            "\"alignment\":{" +
            "\"aligned\":${report.alignment.aligned}," +
            "\"totalEntries\":${report.alignment.totalEntries}," +
            "\"uncompressedEntries\":${report.alignment.uncompressedEntries}," +
            "\"soEntries\":[$soJson]," +
            "\"violations\":[$violJson]" +
            "}," +
            "\"auditReport\":$auditJson," +
            "\"errors\":[$errorsJson]}"
    }

    private fun printUsage(stream: PrintStream) {
        stream.println("Usage: morph-cli verify <apk> [--json] [--audit-report <path>]")
    }
}
