package app.morph.patcher.keystore

import app.morph.nativecore.NativeCore
import app.morph.patcher.config.MorphPaths
import app.morph.patcher.keyring.TrustedKeyringStore
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.UUID

enum class KeyAlgorithm(val jcaAlgorithm: String, val signatureAlgorithm: String) {
    RSA("RSA", "SHA256withRSA"),
    EC("EC", "SHA256withECDSA"),
    ;

    companion object {
        fun parse(value: String): KeyAlgorithm = when (value.trim().uppercase()) {
            "RSA" -> RSA
            "EC", "ECDSA" -> EC
            else -> throw IllegalArgumentException("Unsupported key algorithm '$value'. Supported: RSA, EC")
        }
    }
}

class PublicTestKeyRejectedException(message: String) : SecurityException(message)

object PublicTestKeyGuard {
    /** Well-known AOSP `build/target/product/security/testkey.x509.pem` SHA-256 fingerprint. */
    const val AOSP_TESTKEY_CERT_SHA256: String =
        "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"

    /** Well-known AOSP shared/platform/media public keys that must never be reused for personal signing. */
    val FORBIDDEN_CERT_SHA256: Set<String> = setOf(
        AOSP_TESTKEY_CERT_SHA256,
        "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8", // AOSP platform
        "c9009d01ebf9f5d0302bc71b2fe9aa9a47a432bba17308a3111b75d7b2149025", // AOSP shared
        "465983f7791f2c90b08d580d8f2f53a4c030972540d77169e245102b8309025a", // AOSP media
    )

    val FORBIDDEN_ALIASES: Set<String> = setOf(
        "testkey",
        "androiddebugkey",
        "aosp-testkey",
        "aosp_testkey",
    )

    fun rejectIfForbiddenAlias(alias: String) {
        val normalized = alias.trim().lowercase()
        if (normalized in FORBIDDEN_ALIASES) {
            throw PublicTestKeyRejectedException(
                "Refusing forbidden public testkey alias '$alias'. Morph requires a unique per-installation Device Keystore Vault."
            )
        }
    }

    fun rejectIfPublicTestKeyFingerprint(certSha256Hex: String) {
        val normalized = certSha256Hex.trim().lowercase()
        if (normalized in FORBIDDEN_CERT_SHA256) {
            throw PublicTestKeyRejectedException(
                "Refusing known public AOSP/shared testkey certificate ($normalized). Generate a unique Device Keystore Vault instead."
            )
        }
    }

    fun rejectIfPublicTestKey(alias: String, certificate: X509Certificate) {
        rejectIfForbiddenAlias(alias)
        val certSha256 = TrustedKeyringStore.sha256Hex(certificate.encoded)
        rejectIfPublicTestKeyFingerprint(certSha256)

        val subjectDn = certificate.subjectX500Principal.name
        val normalizedDn = subjectDn.lowercase()
        if (normalizedDn.contains("cn=android debug") ||
            (normalizedDn.contains("ou=android") && normalizedDn.contains("o=android") && normalizedDn.contains("emailaddress=android@android.com"))
        ) {
            throw PublicTestKeyRejectedException(
                "Refusing public Android debug/testkey certificate subject: $subjectDn"
            )
        }
    }
}

data class KeystoreInfo(
    val vaultPath: Path,
    val installationId: String,
    val alias: String,
    val algorithm: String,
    val subject: String,
    val certificateSha256: String,
    val createdAt: String,
    val permissions0600: Boolean,
)

data class KeystoreExportResult(
    val outputPath: Path,
    val installationId: String,
    val certificateSha256: String,
    val fileSizeBytes: Long,
)

data class KeystoreVerifyResult(
    val valid: Boolean,
    val permissions0600: Boolean,
    val info: KeystoreInfo,
)

data class DecryptedKeyMaterial(
    val installationId: String,
    val alias: String,
    val algorithm: KeyAlgorithm,
    val createdAt: String,
    val privateKey: PrivateKey,
    val certificate: X509Certificate,
    val certificateSha256: String,
)

class DeviceKeystoreVault(
    val dataDir: Path = MorphPaths.resolveDataDir(),
    private val clock: Clock = Clock.systemUTC(),
) {
    val keystoreDir: Path = dataDir.resolve("keystore")
    val vaultFile: Path = keystoreDir.resolve("device-keystore.vault")
    val metadataFile: Path = keystoreDir.resolve("device-keystore.meta.json")

    companion object {
        const val DEFAULT_ALIAS: String = "morph-device-signing"
        private const val CERT_VALIDITY_YEARS: Long = 25L
        private val ALIAS_PATTERN = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    }

    fun init(
        passphrase: CharArray,
        alias: String = DEFAULT_ALIAS,
        algorithm: KeyAlgorithm = KeyAlgorithm.RSA,
        force: Boolean = false,
    ): KeystoreInfo {
        require(passphrase.isNotEmpty()) { "Vault passphrase must not be empty" }
        require(ALIAS_PATTERN.matches(alias)) {
            "Invalid keystore alias '$alias'. Use 1-64 characters matching [A-Za-z0-9._-]."
        }
        PublicTestKeyGuard.rejectIfForbiddenAlias(alias)

        if (Files.exists(vaultFile) && !force) {
            throw IllegalStateException(
                "Device Keystore Vault already exists at $vaultFile. Pass --force to replace it."
            )
        }

        val installationId = UUID.randomUUID().toString()
        val createdAt = Instant.now(clock)
        val secureRandom = SecureRandom()

        val keyPair = when (algorithm) {
            KeyAlgorithm.RSA -> KeyPairGenerator.getInstance("RSA").apply {
                initialize(2048, secureRandom)
            }.generateKeyPair()
            KeyAlgorithm.EC -> KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"), secureRandom)
            }.generateKeyPair()
        }

        val subjectDn = "CN=Morph Device Key ${installationId.take(8)}, O=Morph Local Device Vault, OU=$installationId"
        val x500Name = X500Name(subjectDn)
        val serial = BigInteger(128, secureRandom).abs().max(BigInteger.ONE)
        val notBefore = Date.from(createdAt)
        val notAfter = Date.from(createdAt.plus(CERT_VALIDITY_YEARS * 365L, ChronoUnit.DAYS))

        val certBuilder = JcaX509v3CertificateBuilder(
            x500Name,
            serial,
            notBefore,
            notAfter,
            x500Name,
            keyPair.public,
        )
        val signer = JcaContentSignerBuilder(algorithm.signatureAlgorithm).build(keyPair.private)
        val certificate = JcaX509CertificateConverter().getCertificate(certBuilder.build(signer))

        PublicTestKeyGuard.rejectIfPublicTestKey(alias, certificate)

        val certSha256 = TrustedKeyringStore.sha256Hex(certificate.encoded)
        val payloadJson = serializeVaultPayload(
            installationId = installationId,
            alias = alias,
            algorithm = algorithm,
            createdAt = createdAt.toString(),
            privateKeyPkcs8 = keyPair.private.encoded,
            certificateDer = certificate.encoded,
        )
        val payloadBytes = payloadJson.toByteArray(StandardCharsets.UTF_8)
        val passBytes = charArrayToUtf8Bytes(passphrase)

        try {
            NativeCore.writeVaultFile(vaultFile, payloadBytes, passBytes)
        } finally {
            payloadBytes.fill(0)
            passBytes.fill(0)
        }

        val info = KeystoreInfo(
            vaultPath = vaultFile,
            installationId = installationId,
            alias = alias,
            algorithm = algorithm.name,
            subject = certificate.subjectX500Principal.name,
            certificateSha256 = certSha256,
            createdAt = createdAt.toString(),
            permissions0600 = hasStrict0600Permissions(vaultFile),
        )
        writePublicMetadata(info)
        return info
    }

    fun info(targetPath: Path? = null, passphrase: CharArray? = null): KeystoreInfo {
        val resolvedPath = (targetPath ?: vaultFile).toAbsolutePath().normalize()
        require(Files.isRegularFile(resolvedPath)) {
            "Device Keystore Vault not found at $resolvedPath"
        }

        if (passphrase != null && passphrase.isNotEmpty()) {
            val material = loadKeyMaterial(resolvedPath, passphrase)
            return KeystoreInfo(
                vaultPath = resolvedPath,
                installationId = material.installationId,
                alias = material.alias,
                algorithm = material.algorithm.name,
                subject = material.certificate.subjectX500Principal.name,
                certificateSha256 = material.certificateSha256,
                createdAt = material.createdAt,
                permissions0600 = hasStrict0600Permissions(resolvedPath),
            )
        }

        if (resolvedPath == vaultFile.toAbsolutePath().normalize() && Files.isRegularFile(metadataFile)) {
            return parsePublicMetadata(Files.readString(metadataFile, StandardCharsets.UTF_8), resolvedPath)
        }

        throw IllegalArgumentException(
            "Passphrase is required to inspect vault without public metadata sidecar: $resolvedPath"
        )
    }

    fun export(
        passphrase: CharArray,
        outputPath: Path,
        exportPassphrase: CharArray = passphrase,
    ): KeystoreExportResult {
        require(passphrase.isNotEmpty()) { "Vault passphrase must not be empty" }
        require(exportPassphrase.isNotEmpty()) { "Export passphrase must not be empty" }
        require(Files.isRegularFile(vaultFile)) {
            "Device Keystore Vault not found at $vaultFile. Run 'keystore init' first."
        }

        val sourcePassBytes = charArrayToUtf8Bytes(passphrase)
        val exportPassBytes = charArrayToUtf8Bytes(exportPassphrase)
        val plaintext = try {
            NativeCore.readVaultFile(vaultFile, sourcePassBytes)
        } finally {
            sourcePassBytes.fill(0)
        }

        try {
            val material = parseAndValidatePayload(plaintext)
            val normalizedOut = outputPath.toAbsolutePath().normalize()
            NativeCore.writeVaultFile(normalizedOut, plaintext, exportPassBytes)
            return KeystoreExportResult(
                outputPath = normalizedOut,
                installationId = material.installationId,
                certificateSha256 = material.certificateSha256,
                fileSizeBytes = Files.size(normalizedOut),
            )
        } finally {
            plaintext.fill(0)
            exportPassBytes.fill(0)
        }
    }

    fun verify(passphrase: CharArray, targetPath: Path? = null): KeystoreVerifyResult {
        require(passphrase.isNotEmpty()) { "Vault passphrase must not be empty" }
        val resolvedPath = (targetPath ?: vaultFile).toAbsolutePath().normalize()
        require(Files.isRegularFile(resolvedPath)) {
            "Vault file not found at $resolvedPath"
        }

        val material = loadKeyMaterial(resolvedPath, passphrase)
        verifyKeypairConsistency(material)

        val strict0600 = hasStrict0600Permissions(resolvedPath)
        val info = KeystoreInfo(
            vaultPath = resolvedPath,
            installationId = material.installationId,
            alias = material.alias,
            algorithm = material.algorithm.name,
            subject = material.certificate.subjectX500Principal.name,
            certificateSha256 = material.certificateSha256,
            createdAt = material.createdAt,
            permissions0600 = strict0600,
        )
        return KeystoreVerifyResult(
            valid = true,
            permissions0600 = strict0600,
            info = info,
        )
    }

    fun loadKeyMaterial(targetPath: Path = vaultFile, passphrase: CharArray): DecryptedKeyMaterial {
        val passBytes = charArrayToUtf8Bytes(passphrase)
        val plaintext = try {
            NativeCore.readVaultFile(targetPath, passBytes)
        } finally {
            passBytes.fill(0)
        }
        return try {
            parseAndValidatePayload(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun parseAndValidatePayload(plaintext: ByteArray): DecryptedKeyMaterial {
        val json = String(plaintext, StandardCharsets.UTF_8)
        val installationId = extractJsonString(json, "installationId")
        val alias = extractJsonString(json, "alias")
        val algorithm = KeyAlgorithm.parse(extractJsonString(json, "algorithm"))
        val createdAt = extractJsonString(json, "createdAt")
        val privateKeyB64 = extractJsonString(json, "privateKeyPkcs8Base64")
        val certB64 = extractJsonString(json, "certificateX509Base64")

        val privateKeyBytes = Base64.getDecoder().decode(privateKeyB64)
        val certBytes = Base64.getDecoder().decode(certB64)
        try {
            val keyFactory = KeyFactory.getInstance(algorithm.jcaAlgorithm)
            val privateKey = keyFactory.generatePrivate(PKCS8EncodedKeySpec(privateKeyBytes))
            val certFactory = CertificateFactory.getInstance("X.509")
            val certificate = certFactory.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate

            PublicTestKeyGuard.rejectIfPublicTestKey(alias, certificate)

            val certSha256 = TrustedKeyringStore.sha256Hex(certificate.encoded)
            return DecryptedKeyMaterial(
                installationId = installationId,
                alias = alias,
                algorithm = algorithm,
                createdAt = createdAt,
                privateKey = privateKey,
                certificate = certificate,
                certificateSha256 = certSha256,
            )
        } finally {
            privateKeyBytes.fill(0)
        }
    }

    private fun verifyKeypairConsistency(material: DecryptedKeyMaterial) {
        val challenge = ByteArray(32)
        SecureRandom().nextBytes(challenge)

        val signer = Signature.getInstance(material.algorithm.signatureAlgorithm)
        signer.initSign(material.privateKey)
        signer.update(challenge)
        val sig = signer.sign()

        val verifier = Signature.getInstance(material.algorithm.signatureAlgorithm)
        verifier.initVerify(material.certificate.publicKey)
        verifier.update(challenge)
        if (!verifier.verify(sig)) {
            throw SecurityException("Device Keystore Vault private key does not match X.509 certificate public key")
        }
        material.certificate.verify(material.certificate.publicKey)
    }

    private fun writePublicMetadata(info: KeystoreInfo) {
        Files.createDirectories(keystoreDir)
        val json = buildString {
            appendLine("{")
            appendLine("  \"version\": 1,")
            appendLine("  \"installationId\": \"${escapeJson(info.installationId)}\",")
            appendLine("  \"alias\": \"${escapeJson(info.alias)}\",")
            appendLine("  \"algorithm\": \"${escapeJson(info.algorithm)}\",")
            appendLine("  \"subject\": \"${escapeJson(info.subject)}\",")
            appendLine("  \"certificateSha256\": \"${escapeJson(info.certificateSha256)}\",")
            appendLine("  \"createdAt\": \"${escapeJson(info.createdAt)}\"")
            appendLine("}")
        }
        val tmp = keystoreDir.resolve(".device-keystore-meta-${UUID.randomUUID()}.tmp")
        try {
            Files.writeString(tmp, json, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            Files.move(tmp, metadataFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: Exception) {
            Files.deleteIfExists(tmp)
            throw e
        }
    }

    private fun parsePublicMetadata(json: String, resolvedVaultPath: Path): KeystoreInfo {
        return KeystoreInfo(
            vaultPath = resolvedVaultPath,
            installationId = extractJsonString(json, "installationId"),
            alias = extractJsonString(json, "alias"),
            algorithm = extractJsonString(json, "algorithm"),
            subject = extractJsonString(json, "subject"),
            certificateSha256 = extractJsonString(json, "certificateSha256"),
            createdAt = extractJsonString(json, "createdAt"),
            permissions0600 = hasStrict0600Permissions(resolvedVaultPath),
        )
    }

    private fun serializeVaultPayload(
        installationId: String,
        alias: String,
        algorithm: KeyAlgorithm,
        createdAt: String,
        privateKeyPkcs8: ByteArray,
        certificateDer: ByteArray,
    ): String {
        val encoder = Base64.getEncoder()
        return try {
            buildString {
                append("{")
                append("\"version\":1,")
                append("\"installationId\":\"${escapeJson(installationId)}\",")
                append("\"alias\":\"${escapeJson(alias)}\",")
                append("\"algorithm\":\"${escapeJson(algorithm.name)}\",")
                append("\"createdAt\":\"${escapeJson(createdAt)}\",")
                append("\"privateKeyPkcs8Base64\":\"${encoder.encodeToString(privateKeyPkcs8)}\",")
                append("\"certificateX509Base64\":\"${encoder.encodeToString(certificateDer)}\"")
                append("}")
            }
        } finally {
            privateKeyPkcs8.fill(0)
        }
    }

    private fun extractJsonString(json: String, field: String): String {
        val keyMatch = Regex(""""${Regex.escape(field)}"\s*:\s*"""").find(json)
            ?: throw SecurityException("Malformed vault payload: missing field '$field'")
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
        throw SecurityException("Malformed vault payload: unterminated string for field '$field'")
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

    private fun hasStrict0600Permissions(path: Path): Boolean {
        return try {
            PosixFilePermissions.toString(Files.getPosixFilePermissions(path)) == "rw-------"
        } catch (_: UnsupportedOperationException) {
            true
        }
    }

    private fun charArrayToUtf8Bytes(chars: CharArray): ByteArray {
        val byteBuffer: ByteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars))
        val bytes = ByteArray(byteBuffer.remaining())
        byteBuffer.get(bytes)
        if (byteBuffer.hasArray()) {
            byteBuffer.array().fill(0)
        }
        return bytes
    }
}
