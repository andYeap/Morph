package app.morph.cli

import app.morph.patcher.doctor.DoctorEnvironment
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DoctorCliE2eTest {
    @Test
    fun `morph-cli doctor succeeds end-to-end via installed headless binary`() {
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

        val processBuilder = ProcessBuilder(executable.absolutePath, "doctor")
            .directory(File(workspaceRoot))
            .redirectErrorStream(true)
        processBuilder.environment()["JAVA_OPTS"] =
            "-Dmorph.native.library.path=$nativeLibPath -Dmorph.workspace.root=$workspaceRoot"

        val process = processBuilder.start()
        val output = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
        val exitCode = process.waitFor()

        assertEquals(0, exitCode, "Expected exit code 0, got $exitCode.\nOutput:\n$output")
        assertTrue(output.contains("Native Core"), "Missing Native Core section:\n$output")
        assertTrue(output.contains("0.1.0"), "Missing Native Core version:\n$output")
        assertTrue(output.contains("64-bit ABI"), "Missing 64-bit ABI section:\n$output")
        assertTrue(output.contains("JVM"), "Missing JVM section:\n$output")
        assertTrue(output.contains("ADB"), "Missing ADB section:\n$output")
        assertTrue(output.contains("XDG Directories"), "Missing XDG Directories section:\n$output")
        assertTrue(output.contains("Dependency Checksum Locks"), "Missing Dependency Checksum Locks section:\n$output")
        assertTrue(output.contains("Status: HEALTHY"), "Expected healthy status:\n$output")
    }

    @Test
    fun `morph-cli doctor returns non-zero exit code when a required check fails`(@TempDir tempDir: Path) {
        val stdout = ByteArrayOutputStream()
        val stderr = ByteArrayOutputStream()
        val cli = MorphCli(
            environmentProvider = {
                DoctorEnvironment(
                    osArch = "amd64",
                    javaVersion = "21.0.2",
                    javaFeatureVersion = 21,
                    userHome = tempDir,
                    env = emptyMap(),
                    workspaceRoot = tempDir,
                    nativeProbe = { Result.failure(UnsatisfiedLinkError("missing native core")) },
                )
            },
            out = PrintStream(stdout, true, StandardCharsets.UTF_8),
            err = PrintStream(stderr, true, StandardCharsets.UTF_8),
        )

        val exitCode = cli.execute(arrayOf("doctor"))
        val output = stdout.toString(StandardCharsets.UTF_8)

        assertEquals(1, exitCode)
        assertTrue(output.contains("[FAIL] Native Core"), "Expected FAIL for Native Core:\n$output")
        assertTrue(output.contains("Status: UNHEALTHY"), "Expected UNHEALTHY summary:\n$output")
    }

    @Test
    fun `morph-cli distribution contains zero Compose or Skiko GUI dependencies`() {
        val installDistDir = requireNotNull(System.getProperty("morph.cli.installDistDir"))
        val libDir = File(installDistDir, "lib")
        val jarNames = libDir.listFiles().orEmpty().map { it.name.lowercase() }

        assertTrue(jarNames.isNotEmpty(), "Expected jars in ${libDir.absolutePath}")
        val forbidden = jarNames.filter { name ->
            name.contains("skiko") || name.contains("compose") || name.contains("javafx")
        }
        assertTrue(forbidden.isEmpty(), "Headless CLI must not include GUI dependencies, found: $forbidden")
    }
}
