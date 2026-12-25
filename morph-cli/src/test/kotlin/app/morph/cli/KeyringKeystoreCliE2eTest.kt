package app.morph.cli

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class KeyringKeystoreCliE2eTest {
    private data class CliRunResult(
        val exitCode: Int,
        val output: String,
    )

    private fun runCli(
        xdgConfigHome: Path,
        xdgDataHome: Path,
        vararg args: String,
        extraEnv: Map<String, String> = emptyMap(),
        stdinText: String? = null,
    ): CliRunResult {
        val installDistDir = requireNotNull(System.getProperty("morph.cli.installDistDir")) {
            "morph.cli.installDistDir system property must be set"
        }
        val nativeLibPath = requireNotNull(System.getProperty("morph.native.library.path")) {
            "morph.native.library.path system property must be set"
        }
        val workspaceRoot = requireNotNull(System.getProperty("morph.workspace.root")) {
            "morph.workspace.root system property must be set"
        }

        val executable = File(installDistDir, "bin/morph-cli")
        assertTrue(executable.isFile && executable.canExecute(), "CLI binary not found: ${executable.absolutePath}")

        val pb = ProcessBuilder(listOf(executable.absolutePath) + args)
            .directory(File(workspaceRoot))
            .redirectErrorStream(true)
        pb.environment()["JAVA_OPTS"] =
            "-Dmorph.native.library.path=$nativeLibPath -Dmorph.workspace.root=$workspaceRoot"
        pb.environment()["XDG_CONFIG_HOME"] = xdgConfigHome.toAbsolutePath().toString()
        pb.environment()["XDG_DATA_HOME"] = xdgDataHome.toAbsolutePath().toString()
        extraEnv.forEach { (k, v) -> pb.environment()[k] = v }

        val process = pb.start()
        if (stdinText != null) {
            process.outputStream.use { it.write(stdinText.toByteArray(StandardCharsets.UTF_8)) }
        } else {
            process.outputStream.close()
        }
        val output = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
        val exitCode = process.waitFor()
        return CliRunResult(exitCode, output)
    }

    @Test
    fun `morph-cli keyring supports keygen, add, list, and remove in XDG config dir`(@TempDir tempDir: Path) {
        val xdgConfig = tempDir.resolve("config")
        val xdgData = tempDir.resolve("data")

        val keygenRes = runCli(xdgConfig, xdgData, "keyring", "keygen", "local-dev", "--json")
        assertEquals(0, keygenRes.exitCode, "keygen failed:\n${keygenRes.output}")
        assertTrue(keygenRes.output.contains("\"id\":\"local-dev\""), keygenRes.output)

        val privKeyPath = xdgConfig.resolve("morph/keyring/keys/local-dev.ed25519.key")
        assertTrue(Files.isRegularFile(privKeyPath), "Private key file should exist at $privKeyPath")
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(privKeyPath)))

        val extPubHex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
        val addRes = runCli(xdgConfig, xdgData, "keyring", "add", "trusted-friend", extPubHex, "--json")
        assertEquals(0, addRes.exitCode, "add failed:\n${addRes.output}")
        assertTrue(addRes.output.contains("\"id\":\"trusted-friend\""), addRes.output)

        val listRes = runCli(xdgConfig, xdgData, "keyring", "list", "--json")
        assertEquals(0, listRes.exitCode, "list failed:\n${listRes.output}")
        assertTrue(listRes.output.contains("\"id\":\"local-dev\""), listRes.output)
        assertTrue(listRes.output.contains("\"id\":\"trusted-friend\""), listRes.output)

        val removeRes = runCli(xdgConfig, xdgData, "keyring", "remove", "trusted-friend", "--json")
        assertEquals(0, removeRes.exitCode, "remove failed:\n${removeRes.output}")
        assertTrue(removeRes.output.contains("\"removed\":true"), removeRes.output)

        val listAfter = runCli(xdgConfig, xdgData, "keyring", "list", "--json")
        assertEquals(0, listAfter.exitCode)
        assertTrue(listAfter.output.contains("\"id\":\"local-dev\""), listAfter.output)
        assertTrue(!listAfter.output.contains("\"id\":\"trusted-friend\""), listAfter.output)
    }

    @Test
    fun `morph-cli keystore supports init, info, export, verify and rejects testkey, wrong passphrase, and 1-byte tamper`(
        @TempDir tempDir: Path
    ) {
        val xdgConfig = tempDir.resolve("config")
        val xdgData = tempDir.resolve("data")
        val passFile = tempDir.resolve("pass.txt")
        Files.writeString(passFile, "super-secret-passphrase\n", StandardCharsets.UTF_8)

        // 1. Reject public testkey alias
        val testkeyRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "init",
            "--alias",
            "testkey",
            "--passphrase-file",
            passFile.toString(),
        )
        assertNotEquals(0, testkeyRes.exitCode, "testkey alias must be rejected")
        assertTrue(testkeyRes.output.lowercase().contains("testkey"), testkeyRes.output)

        // 2. Init unique vault via passphrase-file
        val initRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "init",
            "--algorithm",
            "EC",
            "--passphrase-file",
            passFile.toString(),
            "--json",
        )
        assertEquals(0, initRes.exitCode, "keystore init failed:\n${initRes.output}")
        assertTrue(initRes.output.contains("\"permissions0600\":true"), initRes.output)

        val vaultFile = xdgData.resolve("morph/keystore/device-keystore.vault")
        assertTrue(Files.isRegularFile(vaultFile))
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(vaultFile)))

        // 3. Info works without passphrase via public metadata
        val infoRes = runCli(xdgConfig, xdgData, "keystore", "info", "--json")
        assertEquals(0, infoRes.exitCode, "keystore info failed:\n${infoRes.output}")
        assertTrue(infoRes.output.contains("\"algorithm\":\"EC\""), infoRes.output)

        // 4. Verify active vault via stdin passphrase
        val verifyRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "verify",
            "--passphrase-stdin",
            "--json",
            stdinText = "super-secret-passphrase\n",
        )
        assertEquals(0, verifyRes.exitCode, "keystore verify failed:\n${verifyRes.output}")
        assertTrue(verifyRes.output.contains("\"valid\":true"), verifyRes.output)

        // 5. Export encrypted backup via env passphrase
        val backupPath = tempDir.resolve("exported/device.vault.bak")
        val exportRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "export",
            backupPath.toString(),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            "--json",
            extraEnv = mapOf("TEST_VAULT_PASS" to "super-secret-passphrase"),
        )
        assertEquals(0, exportRes.exitCode, "keystore export failed:\n${exportRes.output}")
        assertTrue(Files.isRegularFile(backupPath))
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backupPath)))

        // 6. Verify exported backup succeeds
        val verifyBackupRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "verify",
            backupPath.toString(),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            "--json",
            extraEnv = mapOf("TEST_VAULT_PASS" to "super-secret-passphrase"),
        )
        assertEquals(0, verifyBackupRes.exitCode, "verify backup failed:\n${verifyBackupRes.output}")
        assertTrue(verifyBackupRes.output.contains("\"valid\":true"), verifyBackupRes.output)

        // 7. Wrong passphrase fails
        val wrongPassRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "verify",
            backupPath.toString(),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            extraEnv = mapOf("TEST_VAULT_PASS" to "wrong-passphrase"),
        )
        assertNotEquals(0, wrongPassRes.exitCode, "wrong passphrase must fail")

        // 8. 1-byte tamper in backup fails
        val raw = Files.readAllBytes(backupPath)
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0x01).toByte()
        Files.write(backupPath, raw)

        val tamperRes = runCli(
            xdgConfig,
            xdgData,
            "keystore",
            "verify",
            backupPath.toString(),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            extraEnv = mapOf("TEST_VAULT_PASS" to "super-secret-passphrase"),
        )
        assertNotEquals(0, tamperRes.exitCode, "1-byte tampered backup must fail")
    }
}
