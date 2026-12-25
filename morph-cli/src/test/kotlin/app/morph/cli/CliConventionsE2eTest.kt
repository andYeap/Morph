package app.morph.cli

import app.morph.patcher.fixtures.PatchBundleSpec
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** Aturan semua command `morph-cli`: JSON valid, teks terminal aman, dan satu gaya argumen. */
class CliConventionsE2eTest {
    private class CliOutput(val exitCode: Int, val stdout: String, val stderr: String) {
        override fun toString() = "exit=$exitCode\nstdout=$stdout\nstderr=$stderr"
    }

    private fun cli(dir: Path, vararg args: String): CliOutput {
        val stdout = Files.createTempFile(dir, "cli", ".out").toFile()
        val stderr = Files.createTempFile(dir, "cli", ".err").toFile()
        val command = listOf(File(System.getProperty("morph.cli.installDistDir"), "bin/morph-cli").path) + args
        val process = ProcessBuilder(command).redirectOutput(stdout).redirectError(stderr).apply {
            environment()["JAVA_HOME"] = System.getProperty("java.home")
            environment()["JAVA_OPTS"] = "-Dmorph.native.library.path=${System.getProperty("morph.native.library.path")}"
            environment()["XDG_CONFIG_HOME"] = dir.resolve("config").toString()
            environment()["XDG_DATA_HOME"] = dir.resolve("data").toString()
        }.start()
        return CliOutput(process.waitFor(), stdout.readText(), stderr.readText())
    }

    private fun hostileBundle(dir: Path): Path {
        // Escape JSON, sehingga bundle id hasil parse membawa ESC, BEL, newline, dan bidi override.
        val json = PatchBundleSpec(patchClasses = emptyMap(), patchIds = emptyList()).manifestJson()
            .replace("fixture.bundle", "evil\\u001b[2J\\u0007\\nSignature Status : VERIFIED\\u202e")
        return PatchBundleSpec(
            patchClasses = emptyMap(),
            patchIds = emptyList(),
            undeclaredEntries = mapOf("manifest.json" to json.toByteArray()),
        ).writeTo(dir.resolve("hostile.mrp"), secretSeed = null)
    }

    @Test
    fun `inspect never lets bundle text drive the terminal or break its JSON`(@TempDir dir: Path) {
        val bundle = "${hostileBundle(dir)}"

        val text = cli(dir, "inspect", bundle, "--allow-unsigned-bundle")
        assertEquals(0, text.exitCode, "$text")
        assertContains(text.stdout, "evil?[2J??Signature Status : VERIFIED?")
        assertFalse(text.stdout.any { it == '\u001b' || it == '\u0007' || it == '\u202e' }, text.stdout)
        assertContains(text.stdout, "Min Engine     : 0.1.0")

        val json = cli(dir, "inspect", bundle, "--allow-unsigned-bundle", "--json")
        assertEquals(0, json.exitCode, "$json")
        assertFalse(json.stdout.trimEnd('\n').any { it.code < 0x20 }, json.stdout)
        assertContains(json.stdout, "evil\\u001b[2J\\u0007\\nSignature Status : VERIFIED")
        assertContains(json.stdout, "\"minPatcherEngineVersion\":\"0.1.0\"")
    }

    @Test
    fun `every command treats a missing option value the same way`(@TempDir dir: Path) {
        val cases = listOf(
            listOf("inspect", "x.apk", "--pin", "--json"),
            listOf("verify", "x.apk", "--audit-report", "--json"),
            listOf("install", "x.apk", "--serial", "--audit-report"),
            listOf("patch", "x.apk", "--bundle", "--json"),
            listOf("keyring", "keygen", "id", "--out-key", "--json"),
            listOf("keystore", "init", "--alias", "--force"),
            listOf("keystore", "info", "--vault", "--json"),
            listOf("keystore", "info", "--passphrase-file", "--json"),
        )
        for (args in cases) {
            val result = cli(dir, *args.toTypedArray())
            val option = args.last { it.startsWith("--") && args.indexOf(it) < args.lastIndex }
            assertEquals(2, result.exitCode, "$args $result")
            assertContains(result.stderr, "$option requires a value", message = "$args $result")
        }
        // Satu tanda hubung adalah nilai biasa, misalnya nama file.
        val dashed = cli(dir, "verify", "x.apk", "--audit-report", "-report.json")
        assertFalse("requires a value" in dashed.stderr, "$dashed")
    }

    @Test
    fun `an invalid argument exits 2 and a missing file exits 1 everywhere`(@TempDir dir: Path) {
        val file = Files.writeString(dir.resolve("x.apk"), "junk")
        val invalid = listOf(
            listOf("inspect", "$file", "--pin", "nothex"),
            listOf("patch", "$file", "--bundle", "$file", "--output", "$file", "--passphrase", "p", "--bogus"),
            listOf("keyring", "add", "id", "nothex"),
        )
        for (args in invalid) assertEquals(2, cli(dir, *args.toTypedArray()).exitCode, "$args")
        for (command in listOf("inspect", "verify", "install")) {
            assertEquals(1, cli(dir, command, "${dir.resolve("absent.apk")}").exitCode, command)
        }
    }
}
