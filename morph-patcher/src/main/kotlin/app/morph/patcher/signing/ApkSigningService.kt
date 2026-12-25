package app.morph.patcher.signing

import app.morph.nativecore.NativeCore
import app.morph.nativecore.RepackSummary
import app.morph.patcher.audit.SecurityAuditReport
import app.morph.patcher.audit.jsonString
import app.morph.patcher.bundle.JsonValue
import app.morph.patcher.bundle.SimpleJson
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
    val report: SecurityAuditReport? = null,
) {
    fun toJson(): String = buildString {
        append("{")
        append("\"schemaVersion\":$schemaVersion,")
        append("\"status\":${jsonString(status)},")
        append("\"targetPackage\":${jsonString(targetPackage)},")
        append("\"unsigned\":$unsignedBundle,")
        if (signerCertificateSha256 != null) {
            append("\"signerCertificateSha256\":${jsonString(signerCertificateSha256)},")
        }
        if (apkSha256 != null) {
            append("\"apkSha256\":${jsonString(apkSha256)},")
        }
        if (report != null) {
            append("\"report\":${report.toJson()},")
        }
        append("\"generatedAt\":${jsonString(generatedAt)}")
        append("}")
    }

    companion object {
        const val EMBEDDED_ENTRY_NAME: String = "META-INF/morph-audit.json"

        fun parseJson(json: String): SecurityAuditMetadata {
            val root = SimpleJson.parse(json) as? JsonValue.Obj
                ?: throw IllegalArgumentException("Malformed Security Audit JSON: not an object")
            fun missing(kind: String, field: String): Nothing =
                throw IllegalArgumentException("Malformed Security Audit JSON: missing $kind field '$field'")
            fun optionalString(field: String): String? = root.entries[field]?.let {
                (it as? JsonValue.Str)?.value ?: missing("string", field)
            }
            fun string(field: String) = optionalString(field) ?: missing("string", field)
            return SecurityAuditMetadata(
                schemaVersion = (root.entries["schemaVersion"] as? JsonValue.Num)?.asInt()
                    ?: missing("integer", "schemaVersion"),
                status = string("status"),
                targetPackage = string("targetPackage"),
                unsignedBundle = (root.entries["unsigned"] as? JsonValue.Bool)?.value
                    ?: missing("boolean", "unsigned"),
                signerCertificateSha256 = optionalString("signerCertificateSha256"),
                apkSha256 = optionalString("apkSha256"),
                generatedAt = string("generatedAt"),
                report = root.entries["report"]?.let {
                    SecurityAuditReport.fromJson(it as? JsonValue.Obj ?: missing("object", "report"))
                },
            )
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
