package app.morph.patcher.signing

import app.morph.nativecore.NativeCore
import app.morph.nativecore.RepackSummary
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.DecryptedKeyMaterial
import app.morph.patcher.keystore.PublicTestKeyGuard
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import java.io.BufferedOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

data class SecurityAuditMetadata(
    val schemaVersion: Int = 1,
    val status: String = "PASSED",
    val targetPackage: String,
    val unsignedBundle: Boolean = false,
    val signerCertificateSha256: String? = null,
    val apkSha256: String? = null,
    val generatedAt: String = Instant.now().toString(),
) {
    fun toJson(): String = buildString {
        append("{")
        append("\"schemaVersion\":$schemaVersion,")
        append("\"status\":\"${escapeJson(status)}\",")
        append("\"targetPackage\":\"${escapeJson(targetPackage)}\",")
        append("\"unsignedBundle\":$unsignedBundle,")
        if (signerCertificateSha256 != null) {
            append("\"signerCertificateSha256\":\"${escapeJson(signerCertificateSha256)}\",")
        }
        if (apkSha256 != null) {
            append("\"apkSha256\":\"${escapeJson(apkSha256)}\",")
        }
        append("\"generatedAt\":\"${escapeJson(generatedAt)}\"")
        append("}")
    }

    companion object {
        const val EMBEDDED_ENTRY_NAME: String = "META-INF/morph-audit.json"

        fun parseJson(json: String): SecurityAuditMetadata {
            val schemaVersion = extractInt(json, "schemaVersion")
            val status = extractString(json, "status")
            val targetPackage = extractString(json, "targetPackage")
            val unsignedBundle = extractBoolean(json, "unsignedBundle")
            val signerCert = extractOptionalString(json, "signerCertificateSha256")
            val apkSha256 = extractOptionalString(json, "apkSha256")
            val generatedAt = extractString(json, "generatedAt")
            return SecurityAuditMetadata(
                schemaVersion = schemaVersion,
                status = status,
                targetPackage = targetPackage,
                unsignedBundle = unsignedBundle,
                signerCertificateSha256 = signerCert,
                apkSha256 = apkSha256,
                generatedAt = generatedAt,
            )
        }

        private fun extractInt(json: String, field: String): Int {
            val match = Regex(""""${Regex.escape(field)}"\s*:\s*(\d+)""").find(json)
                ?: throw IllegalArgumentException("Malformed Security Audit JSON: missing integer field '$field'")
            return match.groupValues[1].toInt()
        }

        private fun extractBoolean(json: String, field: String): Boolean {
            val match = Regex(""""${Regex.escape(field)}"\s*:\s*(true|false)""").find(json)
                ?: throw IllegalArgumentException("Malformed Security Audit JSON: missing boolean field '$field'")
            return match.groupValues[1].toBooleanStrict()
        }

        private fun extractString(json: String, field: String): String {
            return extractOptionalString(json, field)
                ?: throw IllegalArgumentException("Malformed Security Audit JSON: missing string field '$field'")
        }

        private fun extractOptionalString(json: String, field: String): String? {
            val keyMatch = Regex(""""${Regex.escape(field)}"\s*:\s*"""").find(json)
                ?: return null
            val sb = StringBuilder()
            var i = keyMatch.range.last + 1
            while (i < json.length) {
                val ch = json[i]
                if (ch == '\\' && i + 1 < json.length) {
                    when (val next = json[i + 1]) {
                        '\\' -> sb.append('\\')
                        '"' -> sb.append('"')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        else -> sb.append(next)
                    }
                    i += 2
                } else if (ch == '"') {
                    return sb.toString()
                } else {
                    sb.append(ch)
                    i++
                }
            }
            return sb.toString()
        }

        private fun escapeJson(value: String): String = buildString(value.length) {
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

        private fun unescapeJson(value: String): String {
            val sb = StringBuilder(value.length)
            var i = 0
            while (i < value.length) {
                val ch = value[i]
                if (ch == '\\' && i + 1 < value.length) {
                    when (val next = value[i + 1]) {
                        '\\' -> sb.append('\\')
                        '"' -> sb.append('"')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        else -> sb.append(next)
                    }
                    i += 2
                } else {
                    sb.append(ch)
                    i++
                }
            }
            return sb.toString()
        }
    }
}

data class ApkSignResult(
    val outputApk: Path,
    val apkSha256: String,
    val signerCertificateSha256: String,
    val repackSummary: RepackSummary,
    val embeddedAuditReport: Boolean,
    val sidecarAuditReportPath: Path?,
)

class ApkSigningService {
    companion object {
        const val DEFAULT_MIN_SDK_VERSION: Int = 26

        fun sha256FileHex(path: Path): String {
            val md = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path).use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            }
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }

    /**
     * Repacks the input APK with 4-byte / 16 KiB (.so) alignment in Native Core,
     * optionally embeds the Security Audit metadata before signing so it is
     * cryptographically covered by APK Signature Scheme v2/v3, and signs using
     * Android `apksig` with the unique Device Keystore Vault key.
     */
    fun alignAndSignApk(
        inputApk: Path,
        outputApk: Path,
        keyMaterial: DecryptedKeyMaterial,
        auditMetadata: SecurityAuditMetadata? = null,
        auditSidecarOutput: Path? = null,
        minSdkVersion: Int = DEFAULT_MIN_SDK_VERSION,
    ): ApkSignResult {
        require(Files.isRegularFile(inputApk)) { "Input APK not found: $inputApk" }
        PublicTestKeyGuard.rejectIfPublicTestKey(keyMaterial.alias, keyMaterial.certificate)

        val certSha256 = TrustedKeyringStore.sha256Hex(keyMaterial.certificate.encoded)
        val normalizedOut = outputApk.toAbsolutePath().normalize()
        normalizedOut.parent?.let { Files.createDirectories(it) }

        val workDir = Files.createTempDirectory("morph-sign-")
        try {
            val preRepackApk = if (auditMetadata != null) {
                val boundAudit = auditMetadata.copy(
                    signerCertificateSha256 = certSha256,
                    apkSha256 = null,
                )
                val withAudit = workDir.resolve("with-audit.apk")
                embedAuditMetadata(inputApk, withAudit, boundAudit)
                withAudit
            } else {
                inputApk
            }

            val alignedApk = workDir.resolve("aligned.apk")
            val repackSummary = NativeCore.repackApk(
                inputPath = preRepackApk,
                outputPath = alignedApk,
                stripSignatures = true,
            )

            val signerConfig = ApkSigner.SignerConfig.Builder(
                keyMaterial.alias,
                KeyConfig.Jca(keyMaterial.privateKey),
                listOf(keyMaterial.certificate),
            ).build()

            val signedTmp = normalizedOut.parent.resolve(".morph-signed-${UUID.randomUUID()}.tmp")
            try {
                val signer = ApkSigner.Builder(listOf(signerConfig))
                    .setInputApk(alignedApk.toFile())
                    .setOutputApk(signedTmp.toFile())
                    .setMinSdkVersion(minSdkVersion)
                    .setV1SigningEnabled(false)
                    .setV2SigningEnabled(true)
                    .setV3SigningEnabled(true)
                    .build()
                signer.sign()

                Files.move(
                    signedTmp,
                    normalizedOut,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (e: Exception) {
                Files.deleteIfExists(signedTmp)
                throw e
            }

            val apkSha256 = sha256FileHex(normalizedOut)
            val writtenSidecar = if (auditSidecarOutput != null && auditMetadata != null) {
                val sidecarNormalized = auditSidecarOutput.toAbsolutePath().normalize()
                sidecarNormalized.parent?.let { Files.createDirectories(it) }
                val sidecarReport = auditMetadata.copy(
                    signerCertificateSha256 = certSha256,
                    apkSha256 = apkSha256,
                )
                Files.writeString(
                    sidecarNormalized,
                    sidecarReport.toJson() + "\n",
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE,
                )
                sidecarNormalized
            } else {
                null
            }

            return ApkSignResult(
                outputApk = normalizedOut,
                apkSha256 = apkSha256,
                signerCertificateSha256 = certSha256,
                repackSummary = repackSummary,
                embeddedAuditReport = auditMetadata != null,
                sidecarAuditReportPath = writtenSidecar,
            )
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun embedAuditMetadata(
        inputApk: Path,
        outputApk: Path,
        auditMetadata: SecurityAuditMetadata,
    ) {
        val auditBytes = auditMetadata.toJson().toByteArray(StandardCharsets.UTF_8)
        ZipFile(inputApk.toFile()).use { zipIn ->
            ZipOutputStream(BufferedOutputStream(Files.newOutputStream(outputApk))).use { zipOut ->
                val entries = zipIn.entries()
                val buf = ByteArray(64 * 1024)
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.name == SecurityAuditMetadata.EMBEDDED_ENTRY_NAME) {
                        continue
                    }
                    val outEntry = ZipEntry(entry.name)
                    outEntry.time = entry.time
                    if (entry.method == ZipEntry.STORED) {
                        outEntry.method = ZipEntry.STORED
                        outEntry.size = entry.size
                        outEntry.compressedSize = entry.compressedSize
                        outEntry.crc = entry.crc
                    } else {
                        outEntry.method = ZipEntry.DEFLATED
                    }
                    zipOut.putNextEntry(outEntry)
                    if (!entry.isDirectory) {
                        zipIn.getInputStream(entry).use { input ->
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                zipOut.write(buf, 0, n)
                            }
                        }
                    }
                    zipOut.closeEntry()
                }

                val auditEntry = ZipEntry(SecurityAuditMetadata.EMBEDDED_ENTRY_NAME).apply {
                    method = ZipEntry.STORED
                    size = auditBytes.size.toLong()
                    compressedSize = auditBytes.size.toLong()
                    crc = CRC32().apply { update(auditBytes) }.value
                    time = 0L
                }
                zipOut.putNextEntry(auditEntry)
                zipOut.write(auditBytes)
                zipOut.closeEntry()
            }
        }
    }
}
