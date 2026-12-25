package app.morph.nativecore

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class NativeCoreTest {
    @Test
    fun `loads 64-bit native core over JNI and reports version and ABI`() {
        val info = NativeCore.probe()

        assertEquals("0.1.0", info.version)
        assertTrue(info.is64Bit, "Native Core must run on a 64-bit ABI")
        assertTrue(
            info.abi in setOf("x86_64", "arm64-v8a", "aarch64"),
            "Unexpected Native Core ABI: ${info.abi}"
        )
        assertNotNull(info.libraryPath)
    }

    @Test
    fun `generates distinct 64-byte Ed25519 keypairs over JNI`() {
        val kp1 = NativeCore.generateEd25519Keypair()
        val kp2 = NativeCore.generateEd25519Keypair()

        assertEquals(32, kp1.privateSeed.size)
        assertEquals(32, kp1.publicKey.size)
        assertFalse(kp1.publicKey.contentEquals(kp2.publicKey), "Generated Ed25519 public keys must be unique")
        kp1.zeroize()
        kp2.zeroize()
    }

    @Test
    fun `encrypts decrypts and atomically writes 0600 vault file over JNI while rejecting wrong passphrase and 1-byte tamper`(
        @TempDir tempDir: Path
    ) {
        val vaultPath = tempDir.resolve("device-keystore.vault")
        val payload = "secret-signing-key-bytes".encodeToByteArray()
        val passphrase = "correct-passphrase".encodeToByteArray()

        NativeCore.writeVaultFile(vaultPath, payload, passphrase)

        assertTrue(Files.isRegularFile(vaultPath))
        val perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(vaultPath))
        assertEquals("rw-------", perms, "Vault file must have 0600 permissions")

        val decrypted = NativeCore.readVaultFile(vaultPath, passphrase)
        assertContentEquals(payload, decrypted)

        assertThrows<SecurityException> {
            NativeCore.readVaultFile(vaultPath, "wrong-passphrase".encodeToByteArray())
        }

        // Flip 1 byte in the sealed vault file and verify rejection
        val raw = Files.readAllBytes(vaultPath)
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0x01).toByte()
        Files.write(vaultPath, raw)

        assertThrows<SecurityException> {
            NativeCore.readVaultFile(vaultPath, passphrase)
        }
    }
}
