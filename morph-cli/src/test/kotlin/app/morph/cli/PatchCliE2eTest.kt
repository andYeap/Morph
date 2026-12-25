package app.morph.cli

import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.EXTENSION_CLASS
import app.morph.patcher.fixtures.PREMIUM_CLASS
import app.morph.patcher.fixtures.PatchBundleSpec
import app.morph.patcher.fixtures.TARGET_PACKAGE
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.checkLiteral
import app.morph.patcher.fixtures.classBytes
import app.morph.patcher.fixtures.dexClass
import app.morph.patcher.fixtures.newInstanceOf
import app.morph.patcher.fixtures.extensionDex
import app.morph.patcher.fixtures.constString
import app.morph.patcher.fixtures.readApkClasses
import app.morph.patcher.fixtures.readZip
import app.morph.patcher.fixtures.writeDex
import app.morph.patcher.fixtures.writeSplitBundle
import app.morph.patcher.keyring.TrustedKeyringStore
import fixture.patches.FixturePatch
import fixture.patches.LoadLibraryPatch
import fixture.patches.MARKER
import fixture.patches.ProcessBuilderPatch
import fixture.patches.RuntimeExecPatch
import fixture.patches.SocketPatch
import fixture.patches.UnlockPremiumPatch
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import kotlin.reflect.KClass
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Drives the installed `morph-cli` binary; no engine class is called directly. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PatchCliE2eTest {
    private class CliOutput(val exitCode: Int, val stdout: String, val stderr: String) {
        override fun toString() = "exit=$exitCode\nstdout=$stdout\nstderr=$stderr"
    }

    private lateinit var dir: Path
    private lateinit var secretSeed: ByteArray
    private lateinit var targetApk: Path
    private val developer = DeveloperSigner()
    private val spec = PatchBundleSpec(
        patchClasses = classBytes(UnlockPremiumPatch::class, FixturePatch::class),
        patchIds = listOf("unlock-premium"),
        pins = listOf(developer.certificateSha256),
        runtimeExtensions = mapOf("extensions/helper.mre" to writeDex(dexClass(EXTENSION_CLASS))),
    )

    private fun exec(command: List<String>): CliOutput {
        val stdoutFile = Files.createTempFile(dir, "cli", ".out").toFile()
        val stderrFile = Files.createTempFile(dir, "cli", ".err").toFile()
        val process = ProcessBuilder(command).redirectOutput(stdoutFile).redirectError(stderrFile).apply {
            environment()["JAVA_OPTS"] =
                "-Dmorph.native.library.path=${System.getProperty("morph.native.library.path")}"
            environment()["XDG_CONFIG_HOME"] = dir.resolve("config").toString()
            environment()["XDG_DATA_HOME"] = dir.resolve("data").toString()
            environment()["MORPH_VAULT_PASSPHRASE"] = "e2e-passphrase"
        }.start()
        return CliOutput(process.waitFor(), stdoutFile.readText(), stderrFile.readText())
    }

    private fun cli(vararg args: String) =
        exec(listOf(File(System.getProperty("morph.cli.installDistDir"), "bin/morph-cli").path) + args)

    private fun rea(vararg args: String): String {
        val result = exec(listOf("/home/nganu/.local/bin/rea") + args + "--json")
        assertEquals(0, result.exitCode, "$result")
        return result.stdout
    }

    @BeforeAll
    fun prepare(@TempDir shared: Path) {
        dir = shared
        cli("keyring", "keygen", "e2e").let { assertEquals(0, it.exitCode, "$it") }
        cli("keystore", "init").let { assertEquals(0, it.exitCode, "$it") }
        val key = dir.resolve("config/morph/keyring/keys/e2e.ed25519.key")
        secretSeed = TrustedKeyringStore.fromHex(Files.readString(key).trim())
        targetApk = TargetApkSpec().writeTo(dir.resolve("target.apk"), developer)
    }

    private fun bundle(name: String, spec: PatchBundleSpec, signed: Boolean = true): String =
        spec.writeTo(dir.resolve("$name.mrp"), secretSeed.takeIf { signed }).toString()

    private fun assertRejected(output: Path, result: CliOutput, reason: String) {
        assertEquals(1, result.exitCode, "$result")
        assertContains(result.stderr, reason)
        assertFalse(Files.exists(output), "no Patched APK may exist after a failure")
        assertFalse(Files.exists(output.resolveSibling("${output.fileName}.audit.json")))
    }

    @Test
    fun `patch runs the whole pipeline and REA confirms the Patched APK`() {
        val output = dir.resolve("full.apk")
        val result = cli("patch", "$targetApk", "--bundle", bundle("full", spec), "--output", "$output", "--json")
        assertEquals(0, result.exitCode, "$result")
        assertContains(result.stdout, "\"unsigned\":false")
        assertContains(result.stdout, "\"appliedPatches\":[\"unlock-premium\"]")
        assertContains(result.stdout, "\"soAlignedCount\":1")
        assertContains(result.stdout, "\"auditStatus\":\"PASSED\"")
        assertContains(result.stdout, "\"addedClasses\":[\"com.example.extension.Helper\"]")

        val classes = readApkClasses(readZip(output))
        assertEquals(1, checkLiteral(classes.single { it.type == PREMIUM_CLASS }))
        assertEquals(1, classes.count { it.type == EXTENSION_CLASS })

        val verify = cli("verify", "$output", "--json")
        assertEquals(0, verify.exitCode, "$verify")
        assertContains(verify.stdout, "\"v2Verified\":true,\"v3Verified\":true")
        assertContains(verify.stdout, "\"aligned\":true")
        assertContains(verify.stdout, "\"status\":\"PASSED\"")
        assertContains(verify.stdout, "\"errors\":[]")

        val vaultCert = Regex("\"signerCertificateSha256\":\"([0-9a-f]{64})\"").find(result.stdout)!!.groupValues[1]
        val signature = rea("inspect-apk-signature", "$output")
        assertContains(signature, "\"sha256_fingerprint\":\"$vaultCert\"", ignoreCase = true)
        assertContains(signature, "\"strongest_scheme\":\"v3\"")
        assertContains(signature, "\"matches_apk\":true")
        assertFalse(signature.contains("\"matches_apk\":false"))
        val androidPackage = rea("inspect-android-package", "$output")
        assertContains(androidPackage, TARGET_PACKAGE)
        assertContains(androidPackage, "app.morph.patched")
    }

    @Test
    fun `patch accepts a Split APK Bundle`() {
        val split = writeSplitBundle(dir.resolve("target.apks"), developer)
        val output = dir.resolve("split.apk")
        val result = cli("patch", "$split", "--bundle", bundle("split", spec), "--output", "$output", "--json")
        assertEquals(0, result.exitCode, "$result")
        assertContains(result.stdout, "\"mergedSplitCount\":2")
        assertContains(readZip(output).keys, "lib/arm64-v8a/libfixture.so")
    }

    @Test
    fun `unsigned bundle needs the developer flag and is recorded as unsigned`() {
        val unsigned = bundle("unsigned", spec, signed = false)
        val output = dir.resolve("unsigned.apk")
        assertRejected(output, cli("patch", "$targetApk", "--bundle", unsigned, "--output", "$output"), "unsigned")

        val result = cli("patch", "$targetApk", "--bundle", unsigned, "--output", "$output", "--allow-unsigned-bundle", "--json")
        assertEquals(0, result.exitCode, "$result")
        assertContains(result.stderr, "WARNING: Developer override --allow-unsigned-bundle")
        assertContains(result.stdout, "\"unsigned\":true")
        assertContains(Files.readString(output.resolveSibling("unsigned.apk.audit.json")), "\"unsigned\":true")
        assertContains(String(readZip(output).getValue("META-INF/morph-audit.json")), "\"unsigned\":true")
    }

    @Test
    fun `malicious Patches never produce a Patched APK`() {
        File(MARKER).delete()
        val cases: Map<KClass<*>, Pair<String, String>> = mapOf(
            SocketPatch::class to ("evil-socket" to "java.net.Socket"),
            RuntimeExecPatch::class to ("evil-exec" to "java.lang.Runtime"),
            ProcessBuilderPatch::class to ("evil-process-builder" to "java.lang.ProcessBuilder"),
            LoadLibraryPatch::class to ("evil-load-library" to "java.lang.System.loadLibrary"),
        )
        for ((patch, expected) in cases) {
            val (id, reason) = expected
            val evil = spec.copy(patchClasses = classBytes(patch, FixturePatch::class), patchIds = listOf(id))
            val output = dir.resolve("$id.apk")
            val result = cli("patch", "$targetApk", "--bundle", bundle(id, evil), "--output", "$output")
            assertRejected(output, result, reason)
            assertContains(result.stderr, "Security Error")
        }
        assertFalse(File(MARKER).exists())
    }

    @Test
    fun `Runtime Extensions beyond the Capability Manifest are refused by the Security Audit`() {
        val cases = mapOf(
            "dexclassloader" to (newInstanceOf("Ldalvik/system/DexClassLoader;") to "dalvik.system.DexClassLoader"),
            "evil-url" to (constString("https://evil.example") to "https://evil.example"),
        )
        for ((name, case) in cases) {
            val (instruction, reason) = case
            val evil = spec.copy(runtimeExtensions = mapOf("extensions/$name.mre" to extensionDex(instruction)))
            val output = dir.resolve("$name.apk")
            val result = cli("patch", "$targetApk", "--bundle", bundle(name, evil), "--output", "$output")
            assertRejected(output, result, reason)
            assertContains(result.stderr, "Security Audit rejected")
        }
    }

    @Test
    fun `wrong Source Certificate Pin and incomplete arguments are refused`() {
        val output = dir.resolve("pin.apk")
        val pinned = bundle("pin", spec)
        assertRejected(
            output,
            cli("patch", "$targetApk", "--bundle", pinned, "--output", "$output", "--pin", "ab".repeat(32)),
            "Source Certificate Pin mismatch",
        )
        assertEquals(2, cli("patch", "$targetApk", "--bundle", pinned).exitCode)
        assertEquals(2, cli("patch", "$targetApk", "--bogus").exitCode)
        assertTrue(cli("help").stdout.contains("patch <target>"))
    }
}
