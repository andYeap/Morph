package app.morph.cli

import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.PatchBundleSpec
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.classBytes
import app.morph.patcher.keyring.TrustedKeyringStore
import fixture.patches.FixturePatch
import fixture.patches.NoopPatch
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * Drives `morph-cli install` against a fake `adb` script and a stand-in server socket. The child
 * PATH never contains a real adb, so no device or emulator can be touched.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class InstallCliE2eTest {
    private class CliOutput(val exitCode: Int, val stdout: String, val stderr: String) {
        override fun toString() = "exit=$exitCode\nstdout=$stdout\nstderr=$stderr"
    }

    private lateinit var dir: Path
    private lateinit var patched: Path
    private lateinit var targetApk: Path
    private lateinit var adbLog: Path
    private lateinit var fakeBin: Path
    private val systemPath = "/usr/bin:/bin"

    private fun cli(
        vararg args: String,
        path: String = "$fakeBin:$systemPath",
        env: Map<String, String> = emptyMap(),
    ): CliOutput {
        val stdout = Files.createTempFile(dir, "cli", ".out").toFile()
        val stderr = Files.createTempFile(dir, "cli", ".err").toFile()
        val command = listOf(File(System.getProperty("morph.cli.installDistDir"), "bin/morph-cli").path) + args
        val process = ProcessBuilder(command).redirectOutput(stdout).redirectError(stderr).apply {
            environment().keys.removeAll(setOf("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SERIAL"))
            environment()["PATH"] = path
            environment()["JAVA_HOME"] = System.getProperty("java.home")
            environment()["JAVA_OPTS"] = "-Dmorph.native.library.path=${System.getProperty("morph.native.library.path")}"
            environment()["XDG_CONFIG_HOME"] = dir.resolve("config").toString()
            environment()["XDG_DATA_HOME"] = dir.resolve("data").toString()
            environment()["MORPH_VAULT_PASSPHRASE"] = "e2e-passphrase"
            // A closed port unless a test opens one, so a developer's real adb server is never probed.
            environment()["ANDROID_ADB_SERVER_PORT"] = "1"
            environment().putAll(env)
        }.start()
        return CliOutput(process.waitFor(), stdout.readText(), stderr.readText())
    }

    private fun fakeAdb(reply: String, exitCode: Int = 0) {
        val script = fakeBin.resolve("adb")
        Files.writeString(
            script,
            """
            #!/bin/sh
            echo "${'$'}@" >> "$adbLog"
            for last; do :; done
            sha256sum "${'$'}last" | cut -d' ' -f1 >> "$adbLog"
            echo "Performing Streamed Install"
            echo "$reply"
            exit $exitCode
            """.trimIndent() + "\n",
        )
        script.toFile().setExecutable(true)
    }

    @BeforeAll
    fun prepare(@TempDir shared: Path) {
        dir = shared
        fakeBin = Files.createDirectories(dir.resolve("bin"))
        adbLog = dir.resolve("adb.log")
        check(systemPath.split(':').none { File(it, "adb").exists() }) { "a real adb is on the test PATH" }
        assertEquals(0, cli("keyring", "keygen", "e2e").exitCode)
        assertEquals(0, cli("keystore", "init").exitCode)
        val seed = TrustedKeyringStore.fromHex(
            Files.readString(dir.resolve("config/morph/keyring/keys/e2e.ed25519.key")).trim()
        )
        val developer = DeveloperSigner()
        targetApk = TargetApkSpec().writeTo(dir.resolve("target.apk"), developer)
        val bundle = PatchBundleSpec(
            patchClasses = classBytes(NoopPatch::class, FixturePatch::class),
            patchIds = listOf("noop"),
            pins = listOf(developer.certificateSha256),
        ).writeTo(dir.resolve("noop.mrp"), seed)
        patched = dir.resolve("patched.apk")
        val result = cli("patch", "$targetApk", "--bundle", "$bundle", "--output", "$patched")
        assertEquals(0, result.exitCode, "$result")
    }

    @BeforeEach
    fun reset() {
        Files.deleteIfExists(adbLog)
        fakeAdb("Success")
    }

    private fun sha256(path: Path) = java.security.MessageDigest.getInstance("SHA-256")
        .digest(Files.readAllBytes(path)).joinToString("") { "%02x".format(it) }

    @Test
    fun `install verifies first, then sends the verified bytes through adb`() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val result = cli(
                "install", "$patched", "--serial", "emulator-fake",
                env = mapOf("ANDROID_ADB_SERVER_PORT" to "${server.localPort}"),
            )
            assertEquals(0, result.exitCode, "$result")
            assertContains(result.stdout, "Security Audit PASSED")
            assertContains(result.stdout, "127.0.0.1:${server.localPort} listening")
        }
        val (arguments, digest) = Files.readAllLines(adbLog)
        assertContains(arguments, "-s emulator-fake install -r ")
        assertEquals(sha256(patched), digest)
    }

    @Test
    fun `adb is found under ANDROID_HOME when PATH has none`() {
        val sdk = Files.createDirectories(dir.resolve("sdk/platform-tools"))
        Files.copy(fakeBin.resolve("adb"), sdk.resolve("adb"), StandardCopyOption.REPLACE_EXISTING)
        sdk.resolve("adb").toFile().setExecutable(true)
        val result = cli("install", "$patched", path = systemPath, env = mapOf("ANDROID_HOME" to "${sdk.parent}"))
        assertEquals(0, result.exitCode, "$result")
        assertContains(result.stdout, "not running")
    }

    @Test
    fun `an APK that fails verification never reaches adb`() {
        val tampered = dir.resolve("tampered.apk")
        val bytes = Files.readAllBytes(patched)
        bytes[bytes.size / 2] = (bytes[bytes.size / 2] + 1).toByte()
        Files.write(tampered, bytes)
        val report = dir.resolve("patched.apk.audit.json")
        val failed = dir.resolve("failed.audit.json")
        Files.writeString(failed, Files.readString(report).replace("\"PASSED\"", "\"FAILED\""))

        // Signed by someone else, with no signed report inside; an unsigned sidecar must not stand in for it.
        val forged = dir.resolve("forged.audit.json")
        Files.writeString(
            forged,
            Files.readString(report)
                .replace(Regex("\"apkSha256\":\"[0-9a-f]+\""), "\"apkSha256\":\"${sha256(targetApk)}\"")
                .replace(Regex("\"signerCertificateSha256\":\"[0-9a-f]+\","), ""),
        )

        for (args in listOf(
            listOf("$tampered"),
            listOf("$targetApk"),
            listOf("$targetApk", "--audit-report", "$forged"),
            listOf("$patched", "--audit-report", "$failed"),
        )) {
            val result = cli("install", *args.toTypedArray())
            assertEquals(1, result.exitCode, "$result")
            assertContains(result.stderr, "nothing was sent to the device")
        }
        assertFalse(Files.exists(adbLog))
    }

    @Test
    fun `adb failures and a missing binary are reported`() {
        fakeAdb("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]")
        cli("install", "$patched").let {
            assertEquals(1, it.exitCode, "$it")
            assertContains(it.stderr, "INSTALL_FAILED_UPDATE_INCOMPATIBLE")
        }
        fakeAdb("error: no devices/emulators found", exitCode = 1)
        cli("install", "$patched").let {
            assertEquals(1, it.exitCode, "$it")
            assertContains(it.stderr, "no devices")
        }
        cli("install", "$patched", path = systemPath).let {
            assertEquals(1, it.exitCode, "$it")
            assertContains(it.stderr, "adb binary was not found")
        }
        assertEquals(2, cli("install", "$patched", "--serial").exitCode)
        assertContains(cli("help").stdout, "install <apk>")
    }
}
