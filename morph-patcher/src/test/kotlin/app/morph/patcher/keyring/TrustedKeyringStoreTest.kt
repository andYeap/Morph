package app.morph.patcher.keyring

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TrustedKeyringStoreTest {
    @Test
    fun `keygen creates Ed25519 keypair, trusts public key, and writes 0600 private key file`(
        @TempDir tempDir: Path
    ) {
        val store = TrustedKeyringStore(configDir = tempDir)

        val result = store.keygen("personal-maintainer")

        assertEquals("personal-maintainer", result.entry.id)
        assertEquals(64, result.entry.publicKeyHex.length)
        assertEquals(64, result.entry.fingerprintSha256.length)
        assertTrue(Files.isRegularFile(result.privateKeyPath))

        val perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(result.privateKeyPath))
        assertEquals("rw-------", perms, "Ed25519 private key file must have 0600 permissions")

        // Reloading from disk must return the persisted trusted key
        val reloaded = TrustedKeyringStore(configDir = tempDir).list()
        assertEquals(1, reloaded.size)
        assertEquals(result.entry.id, reloaded.single().id)
        assertEquals(result.entry.publicKeyHex, reloaded.single().publicKeyHex)
        assertEquals(result.entry.fingerprintSha256, reloaded.single().fingerprintSha256)
    }

    @Test
    fun `add, list, and remove manage trusted Ed25519 public keys and reject invalid or duplicate entries`(
        @TempDir tempDir: Path
    ) {
        val store = TrustedKeyringStore(configDir = tempDir)
        val validHex1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val validHex2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

        val entry1 = store.add("alpha", validHex1)
        val entry2 = store.add("beta", validHex2)

        assertEquals(listOf("alpha", "beta"), store.list().map { it.id })

        // Reject invalid hex / wrong length
        assertThrows<IllegalArgumentException> { store.add("bad-len", "abcd") }
        assertThrows<IllegalArgumentException> { store.add("bad-hex", "z".repeat(64)) }

        // Reject duplicate id or duplicate public key
        assertThrows<IllegalArgumentException> { store.add("alpha", validHex2) }
        assertThrows<IllegalArgumentException> { store.add("gamma", validHex1) }

        // Remove by id
        val removed1 = store.remove("alpha")
        assertEquals(entry1.id, removed1.id)
        assertEquals(listOf("beta"), store.list().map { it.id })

        // Remove by SHA-256 fingerprint
        val removed2 = store.remove(entry2.fingerprintSha256)
        assertEquals(entry2.id, removed2.id)
        assertTrue(store.list().isEmpty())

        // Removing missing key fails
        assertThrows<NoSuchElementException> { store.remove("non-existent") }
    }

    @Test
    fun `reads any valid JSON layout of the keyring and refuses a broken one`(@TempDir tempDir: Path) {
        val store = TrustedKeyringStore(configDir = tempDir)
        val entry = store.keygen("maintainer").entry
        Files.writeString(
            store.keyringFile,
            """
            {"keys":[{"addedAt":"${entry.addedAt}","id":"maintainer","note":"hand edited",
              "fingerprintSha256":"${entry.fingerprintSha256}","publicKeyHex":"${entry.publicKeyHex}"}],"version":1}
            """.trimIndent(),
        )
        assertEquals(listOf(entry), store.list())

        // Keyring rusak yang dibaca kosong akan membuat penulisan berikutnya membuang semua kunci.
        Files.writeString(store.keyringFile, "{\"keys\":[{\"id\":\"maintainer\"")
        assertThrows<IllegalArgumentException> { store.list() }
    }
}
