package app.morph.cli

import java.nio.file.Files
import app.morph.patcher.bundle.jsonStringOrNull
import app.morph.patcher.bundle.jsonString
import app.morph.patcher.verify.PatchedApkVerificationReport
import app.morph.patcher.verify.PatchedApkVerifier
import java.io.PrintStream
import java.nio.file.Path

internal class VerifyCommand(
    private val verifierProvider: () -> PatchedApkVerifier,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    fun execute(args: List<String>): Int = runCommand(err, ::printUsage) { verify(Args(args)) }

    private fun verify(args: Args): Int {
        var asJson = false
        var auditReportPath: Path? = null
        val positional = mutableListOf<String>()

        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--json" -> asJson = true
                "--audit-report" -> auditReportPath = Path.of(args.value(arg))
                "-h", "--help", "help" -> {
                    printUsage(out)
                    return 0
                }
                else -> {
                    if (arg.startsWith("-")) throw UsageException("Unknown option for verify: $arg")
                    positional += arg
                }
            }
        }
        if (positional.size != 1) throw UsageException("verify takes exactly one APK path")

        val apkPath = Path.of(positional[0])
        fun failed(message: String, exitCode: Int): Int {
            if (asJson) {
                out.println("{\"valid\":false,\"error\":${jsonString(message)}}")
            } else {
                err.line("Verification error: $message")
            }
            return exitCode
        }
        if (!Files.isRegularFile(apkPath)) return failed("APK file not found: $apkPath", 1)

        val report = try {
            verifierProvider().verify(apkPath = apkPath, auditReportPath = auditReportPath)
        } catch (e: Exception) {
            return failed(e.message ?: e.javaClass.simpleName, exitCodeFor(e))
        }

        if (asJson) {
            out.println(formatJson(report))
        } else {
            out.print(formatText(report))
        }
        return if (report.valid) 0 else 1
    }

    private fun formatText(report: PatchedApkVerificationReport): String = buildString {
        line("Morph Patched APK Verification")
        line("==============================")
        line("APK:       ${report.apkPath}")
        line("SHA-256:   ${report.apkSha256}")
        line(
            "Signature: ${if (report.signature.verified) "PASS" else "FAIL"} " +
                "(v2=${report.signature.v2Verified}, v3=${report.signature.v3Verified})"
        )
        for (cert in report.signature.signerCertificatesSha256) {
            line("  Signer:  $cert")
        }
        line(
            "Alignment: ${if (report.alignment.aligned) "PASS" else "FAIL"} " +
                "(.so=${report.alignment.soEntries.size}, stored=${report.alignment.uncompressedEntries})"
        )
        for (so in report.alignment.soEntries) {
            line(
                "  .so:     ${so.name} offset=${so.dataOffset} stored=${so.stored} aligned16k=${so.aligned16k}"
            )
        }
        line(
            "Audit:     ${if (report.auditReport.valid) "PASS" else "FAIL"} " +
                "(present=${report.auditReport.present}, source=${report.auditReport.source ?: "none"})"
        )
        report.auditReport.metadata?.let { meta ->
            line("  Package: ${meta.targetPackage} status=${meta.status.name} unsigned=${meta.unsignedBundle}")
            for (summary in meta.report.summaryLines()) line("  $summary")
        }
        if (report.errors.isNotEmpty()) {
            line("Errors:")
            for (error in report.errors) {
                line("  - $error")
            }
        }
        line("------------------------------")
        line("Status:    ${if (report.valid) "VALID" else "INVALID"}")
    }

    private fun formatJson(report: PatchedApkVerificationReport): String {
        val certsJson = report.signature.signerCertificatesSha256.joinToString(",") {
            jsonString(it)
        }
        val soJson = report.alignment.soEntries.joinToString(",") { so ->
            "{\"name\":${jsonString(so.name)}," +
                "\"dataOffset\":${so.dataOffset}," +
                "\"sizeBytes\":${so.sizeBytes}," +
                "\"stored\":${so.stored}," +
                "\"aligned16k\":${so.aligned16k}}"
        }
        val violJson = report.alignment.violations.joinToString(",") {
            jsonString(it)
        }
        val errorsJson = report.errors.joinToString(",") {
            jsonString(it)
        }
        val meta = report.auditReport.metadata
        val auditJson = buildString {
            append("{\"present\":${report.auditReport.present},")
            append("\"valid\":${report.auditReport.valid},")
            append("\"source\":${jsonStringOrNull(report.auditReport.source)}")
            if (meta != null) {
                append(",\"status\":\"${meta.status.name}\"")
                append(",\"targetPackage\":${jsonString(meta.targetPackage)}")
                append(",\"unsigned\":${meta.unsignedBundle}")
                append(",\"report\":${meta.report.toJson()}")
            }
            append("}")
        }

        return "{\"valid\":${report.valid}," +
            "\"apkPath\":${jsonString(report.apkPath.toString())}," +
            "\"apkSha256\":${jsonString(report.apkSha256)}," +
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
