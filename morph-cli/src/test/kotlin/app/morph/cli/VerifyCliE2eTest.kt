package app.morph.cli

import app.morph.patcher.fixtures.TARGET_PACKAGE
import app.morph.patcher.fixtures.DUMMY_SO
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.audit.SecurityAuditReport
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keystore.KeyAlgorithm
import app.morph.patcher.signing.ApkSigningService
import app.morph.patcher.signing.SecurityAuditMetadata
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class VerifyCliE2eTest {
    private data class CliRunResult(
        val exitCode: Int,
        val output: String,
    )

    private fun runCli(
        xdgConfigHome: Path,
        xdgDataHome: Path,
        vararg args: String,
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

        val process = pb.start()
        process.outputStream.close()
        val output = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
        val exitCode = process.waitFor()
        return CliRunResult(exitCode, output)
    }

    @Test
    fun `morph-cli verify validates v2 and v3 signatures, 16 KiB so alignment, and Security Audit metadata`(
        @TempDir tempDir: Path
    ) {
        val xdgConfig = tempDir.resolve("config")
        val xdgData = tempDir.resolve("data")

        // Create unique Device Keystore Vault and sign a synthetic APK with .so
        val vault = DeviceKeystoreVault(dataDir = xdgData.resolve("morph"))
        val pass = "cli-verify-pass".toCharArray()
        val vaultInfo = vault.init(passphrase = pass, algorithm = KeyAlgorithm.EC)
        val keyMaterial = vault.loadKeyMaterial(passphrase = pass)

        val inputApk = tempDir.resolve("raw.apk")
        // A real binary Manifest: verify compares its package with the Security Audit report.
        TargetApkSpec(extraEntries = mapOf("lib/arm64-v8a/libverify.so" to DUMMY_SO))
            .writeTo(inputApk, DeveloperSigner())

        val patchedApk = tempDir.resolve("patched.apk")
        val sidecarAudit = tempDir.resolve("patched.audit.json")
        ApkSigningService().alignAndSignApk(
            inputApk = inputApk,
            outputApk = patchedApk,
            keyMaterial = keyMaterial,
            auditMetadata = SecurityAuditMetadata(targetPackage = TARGET_PACKAGE, report = SecurityAuditReport()),
            auditSidecarOutput = sidecarAudit,
        )

        // 1. Verify via embedded Security Audit metadata
        val verifyEmbedded = runCli(xdgConfig, xdgData, "verify", patchedApk.toString(), "--json")
        assertEquals(0, verifyEmbedded.exitCode, "morph-cli verify failed:\n${verifyEmbedded.output}")
        assertTrue(verifyEmbedded.output.contains("\"valid\":true"), verifyEmbedded.output)
        assertTrue(verifyEmbedded.output.contains("\"v2Verified\":true"), verifyEmbedded.output)
        assertTrue(verifyEmbedded.output.contains("\"v3Verified\":true"), verifyEmbedded.output)
        assertTrue(verifyEmbedded.output.contains("\"aligned\":true"), verifyEmbedded.output)
        assertTrue(verifyEmbedded.output.contains("\"aligned16k\":true"), verifyEmbedded.output)
        assertTrue(verifyEmbedded.output.contains(vaultInfo.certificateSha256), verifyEmbedded.output)

        // 2. Verify via explicit --audit-report sidecar
        val verifySidecar = runCli(
            xdgConfig,
            xdgData,
            "verify",
            patchedApk.toString(),
            "--audit-report",
            sidecarAudit.toString(),
            "--json",
        )
        assertEquals(0, verifySidecar.exitCode, "morph-cli verify --audit-report failed:\n${verifySidecar.output}")
        assertTrue(verifySidecar.output.contains("\"source\":\"sidecar\""), verifySidecar.output)

        // Another installation's vault does not accept this APK.
        val elsewhere = tempDir.resolve("other-data")
        DeviceKeystoreVault(dataDir = elsewhere.resolve("morph")).init(passphrase = pass, algorithm = KeyAlgorithm.EC)
        val foreign = runCli(xdgConfig, elsewhere, "verify", patchedApk.toString())
        assertNotEquals(0, foreign.exitCode, foreign.output)
        assertTrue("does not belong to this Device Keystore Vault" in foreign.output, foreign.output)

        // 3. Unaligned unsigned APK fails with non-zero exit code
        val verifyRaw = runCli(xdgConfig, xdgData, "verify", inputApk.toString(), "--json")
        assertNotEquals(0, verifyRaw.exitCode, "Raw unsigned unaligned APK must fail verify")
        assertTrue(verifyRaw.output.contains("\"valid\":false"), verifyRaw.output)
    }
}
