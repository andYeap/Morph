package app.morph.patcher.keyring

import app.morph.nativecore.NativeCore
import app.morph.patcher.config.MorphPaths
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.util.UUID

data class TrustedKeyEntry(
    val id: String,
    val publicKeyHex: String,
    val fingerprintSha256: String,
    val addedAt: String,
)

data class KeygenResult(
    val entry: TrustedKeyEntry,
    val privateKeyPath: Path,
)

class TrustedKeyringStore(
    val configDir: Path = MorphPaths.resolveConfigDir(),
    private val clock: Clock = Clock.systemUTC(),
) {
    val keyringDir: Path = configDir.resolve("keyring")
    val keyringFile: Path = keyringDir.resolve("trusted-keys.json")
    val privateKeysDir: Path = keyringDir.resolve("keys")

    companion object {
        private val ID_PATTERN = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
        private val HEX_64_PATTERN = Regex("^[0-9a-fA-F]{64}$")

        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return toHex(digest)
        }

        fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        fun fromHex(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "Hex string must have even length" }
            return ByteArray(hex.length / 2) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        }
    }

    fun keygen(id: String, privateKeyOutPath: Path? = null): KeygenResult {
        validateId(id)
        val existing = loadEntries()
        require(existing.none { it.id == id }) {
            "Trusted Keyring already contains a key with id '$id'"
        }

        val keypair = NativeCore.generateEd25519Keypair()
        try {
            val publicKeyHex = toHex(keypair.publicKey)
            val targetPrivateKeyPath = (privateKeyOutPath ?: privateKeysDir.resolve("$id.ed25519.key"))
                .toAbsolutePath()
                .normalize()
            require(!Files.exists(targetPrivateKeyPath)) {
                "Private key output path already exists: $targetPrivateKeyPath"
            }

            writeRestrictedSecretFile(targetPrivateKeyPath, toHex(keypair.privateSeed).toByteArray(StandardCharsets.UTF_8))

            val entry = TrustedKeyEntry(
                id = id,
                publicKeyHex = publicKeyHex,
                fingerprintSha256 = sha256Hex(keypair.publicKey),
                addedAt = Instant.now(clock).toString(),
            )
            saveEntries(existing + entry)
            return KeygenResult(entry = entry, privateKeyPath = targetPrivateKeyPath)
        } finally {
            keypair.zeroize()
        }
    }

    fun add(id: String, publicKeyHex: String): TrustedKeyEntry {
        validateId(id)
        val normalizedHex = publicKeyHex.trim().lowercase()
        require(HEX_64_PATTERN.matches(normalizedHex)) {
            "Ed25519 public key must be exactly 64 hexadecimal characters (32 bytes)"
        }

        val existing = loadEntries()
        require(existing.none { it.id == id }) {
            "Trusted Keyring already contains a key with id '$id'"
        }
        require(existing.none { it.publicKeyHex == normalizedHex }) {
            "Trusted Keyring already trusts this Ed25519 public key"
        }

        val publicKeyBytes = fromHex(normalizedHex)
        val entry = TrustedKeyEntry(
            id = id,
            publicKeyHex = normalizedHex,
            fingerprintSha256 = sha256Hex(publicKeyBytes),
            addedAt = Instant.now(clock).toString(),
        )
        saveEntries(existing + entry)
        return entry
    }

    fun list(): List<TrustedKeyEntry> {
        return loadEntries().sortedBy { it.id }
    }

    fun remove(idOrFingerprint: String): TrustedKeyEntry {
        val query = idOrFingerprint.trim()
        require(query.isNotEmpty()) { "Key id or SHA-256 fingerprint must not be blank" }

        val existing = loadEntries()
        val match = existing.firstOrNull {
            it.id == query || it.fingerprintSha256.equals(query, ignoreCase = true)
        } ?: throw NoSuchElementException("No trusted key found matching '$query'")

        saveEntries(existing.filterNot { it.id == match.id })
        return match
    }

    private fun validateId(id: String) {
        require(ID_PATTERN.matches(id)) {
            "Invalid key id '$id'. Use 1-64 characters matching [A-Za-z0-9._-], starting with alphanumeric."
        }
    }

    private fun loadEntries(): List<TrustedKeyEntry> {
        if (!Files.isRegularFile(keyringFile)) return emptyList()
        val content = Files.readString(keyringFile, StandardCharsets.UTF_8)
        return parseKeyringJson(content)
    }

    private fun saveEntries(entries: List<TrustedKeyEntry>) {
        Files.createDirectories(keyringDir)
        val json = serializeKeyringJson(entries.sortedBy { it.id })
        val tmp = keyringDir.resolve(".trusted-keys-${UUID.randomUUID()}.tmp")
        try {
            Files.writeString(
                tmp,
                json,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
            )
            Files.move(tmp, keyringFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: Exception) {
            Files.deleteIfExists(tmp)
            throw e
        }
    }

    private fun writeRestrictedSecretFile(path: Path, secretBytes: ByteArray) {
        val parent = path.parent
        if (parent != null) {
            Files.createDirectories(parent)
        }
        val tmp = (parent ?: Path.of(".")).resolve(".key-${UUID.randomUUID()}.tmp")
        try {
            val posixAttr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            try {
                Files.createFile(tmp, posixAttr)
            } catch (_: UnsupportedOperationException) {
                Files.createFile(tmp)
            }
            Files.write(tmp, secretBytes, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"))
            } catch (_: UnsupportedOperationException) {
                // Non-POSIX filesystem fallback
            }
            Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            try {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            } catch (_: UnsupportedOperationException) {
                // Non-POSIX filesystem fallback
            }
        } catch (e: Exception) {
            Files.deleteIfExists(tmp)
            throw e
        } finally {
            secretBytes.fill(0)
        }
    }

    private fun serializeKeyringJson(entries: List<TrustedKeyEntry>): String {
        val sb = StringBuilder()
        sb.appendLine("{")
        sb.appendLine("  \"version\": 1,")
        sb.append("  \"keys\": [")
        if (entries.isNotEmpty()) {
            sb.appendLine()
            entries.forEachIndexed { idx, entry ->
                val comma = if (idx < entries.lastIndex) "," else ""
                sb.appendLine(
                    "    {\"id\":\"${escapeJson(entry.id)}\"," +
                        "\"publicKeyHex\":\"${escapeJson(entry.publicKeyHex)}\"," +
                        "\"fingerprintSha256\":\"${escapeJson(entry.fingerprintSha256)}\"," +
                        "\"addedAt\":\"${escapeJson(entry.addedAt)}\"}$comma"
                )
            }
            sb.append("  ")
        }
        sb.appendLine("]")
        sb.appendLine("}")
        return sb.toString()
    }

    private fun parseKeyringJson(json: String): List<TrustedKeyEntry> {
        val entryRegex = Regex(
            """\{\s*"id"\s*:\s*"([^"]+)"\s*,\s*"publicKeyHex"\s*:\s*"([^"]+)"\s*,\s*"fingerprintSha256"\s*:\s*"([^"]+)"\s*,\s*"addedAt"\s*:\s*"([^"]+)"\s*\}"""
        )
        return entryRegex.findAll(json).map { match ->
            TrustedKeyEntry(
                id = match.groupValues[1],
                publicKeyHex = match.groupValues[2],
                fingerprintSha256 = match.groupValues[3],
                addedAt = match.groupValues[4],
            )
        }.toList()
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
}
