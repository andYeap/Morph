package app.morph.patcher.keystore

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class DeviceKeystoreVaultTest {
    @Test
    fun `init creates unique per-installation signing keypair sealed with 0600 permissions`(
        @TempDir tempDir: Path
    ) {
        val vaultA = DeviceKeystoreVault(dataDir = tempDir.resolve("install-a"))
        val vaultB = DeviceKeystoreVault(dataDir = tempDir.resolve("install-b"))

        val infoA = vaultA.init(passphrase = "pass-a".toCharArray())
        val infoB = vaultB.init(passphrase = "pass-b".toCharArray())

        assertNotEquals(infoA.installationId, infoB.installationId)
        assertNotEquals(infoA.certificateSha256, infoB.certificateSha256)
        assertEquals(64, infoA.certificateSha256.length)
        assertEquals("RSA", infoA.algorithm)
        assertTrue(Files.isRegularFile(vaultA.vaultFile))

        val perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(vaultA.vaultFile))
        assertEquals("rw-------", perms, "Device Keystore Vault must have 0600 permissions")

        // Second init without force must fail
        assertThrows<IllegalStateException> {
            vaultA.init(passphrase = "pass-a".toCharArray())
        }
    }

    @Test
    fun `info, export, and verify work end-to-end and reject wrong passphrase or 1-byte tamper`(
        @TempDir tempDir: Path
    ) {
        val vault = DeviceKeystoreVault(dataDir = tempDir.resolve("data"))
        val created = vault.init(passphrase = "vault-pass-1".toCharArray(), algorithm = KeyAlgorithm.EC)

        val info = vault.info()
        assertEquals(created.installationId, info.installationId)
        assertEquals(created.certificateSha256, info.certificateSha256)
        assertEquals("EC", info.algorithm)

        val verified = vault.verify(passphrase = "vault-pass-1".toCharArray())
        assertTrue(verified.valid)
        assertTrue(verified.permissions0600)
        assertEquals(created.certificateSha256, verified.info.certificateSha256)

        // Export encrypted backup with fresh random salt & nonce
        val backupPath = tempDir.resolve("backup/device-backup.vault")
        val exported = vault.export(
            passphrase = "vault-pass-1".toCharArray(),
            outputPath = backupPath,
            exportPassphrase = "backup-pass-2".toCharArray(),
        )
        assertEquals(created.certificateSha256, exported.certificateSha256)
        assertTrue(Files.isRegularFile(backupPath))
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backupPath)))
        assertFalse(
            Files.readAllBytes(vault.vaultFile).contentEquals(Files.readAllBytes(backupPath)),
            "Exported backup must be re-sealed with fresh salt/nonce"
        )

        // Verify exported backup succeeds with backup passphrase
        val backupVerified = vault.verify(passphrase = "backup-pass-2".toCharArray(), targetPath = backupPath)
        assertTrue(backupVerified.valid)
        assertEquals(created.certificateSha256, backupVerified.info.certificateSha256)

        // Wrong passphrase rejected
        assertThrows<SecurityException> {
            vault.verify(passphrase = "wrong-pass".toCharArray(), targetPath = backupPath)
        }

        // 1-byte tamper in exported backup rejected
        val raw = Files.readAllBytes(backupPath)
        raw[raw.size / 2] = (raw[raw.size / 2].toInt() xor 0x01).toByte()
        Files.write(backupPath, raw)

        assertThrows<SecurityException> {
            vault.verify(passphrase = "backup-pass-2".toCharArray(), targetPath = backupPath)
        }
    }

    @Test
    fun `hard-rejects public testkey aliases, known AOSP testkey fingerprints, and Android Debug certificates`(
        @TempDir tempDir: Path
    ) {
        val vault = DeviceKeystoreVault(dataDir = tempDir)

        // Reject forbidden alias
        assertThrows<PublicTestKeyRejectedException> {
            vault.init(passphrase = "pass".toCharArray(), alias = "testkey")
        }
        assertThrows<PublicTestKeyRejectedException> {
            vault.init(passphrase = "pass".toCharArray(), alias = "androiddebugkey")
        }

        // Reject known AOSP testkey SHA-256 fingerprint
        assertThrows<PublicTestKeyRejectedException> {
            PublicTestKeyGuard.rejectIfPublicTestKeyFingerprint(
                PublicTestKeyGuard.AOSP_TESTKEY_CERT_SHA256
            )
        }

        // Reject Android Debug X.509 certificate
        val debugCert = generateSelfSignedCert("CN=Android Debug, O=Android, C=US")
        assertThrows<PublicTestKeyRejectedException> {
            PublicTestKeyGuard.rejectIfPublicTestKey(alias = "morph-key", certificate = debugCert)
        }
    }

    private fun generateSelfSignedCert(dn: String): X509Certificate {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val kp = kpg.generateKeyPair()
        val now = Date()
        val expiry = Date(now.time + 86_400_000L)
        val name = X500Name(dn)
        val builder = JcaX509v3CertificateBuilder(
            name,
            BigInteger(64, SecureRandom()).abs(),
            now,
            expiry,
            name,
            kp.public,
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }
}
