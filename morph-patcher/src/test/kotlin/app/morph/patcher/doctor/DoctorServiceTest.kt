package app.morph.patcher.doctor

import app.morph.nativecore.NativeCoreInfo
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DoctorServiceTest {
    @Test
    fun `reports healthy when all required checks pass and adb is available`(@TempDir tempDir: Path) {
        val fakeBin = Files.createDirectories(tempDir.resolve("bin"))
        val fakeAdb = fakeBin.resolve("adb")
        Files.writeString(fakeAdb, "#!/bin/sh\n")
        fakeAdb.toFile().setExecutable(true)

        val workspace = createLockedWorkspace(tempDir.resolve("workspace"))
        val xdgRoot = tempDir.resolve("xdg")

        val env = DoctorEnvironment(
            osArch = "amd64",
            javaVersion = "21.0.2",
            javaFeatureVersion = 21,
            userHome = tempDir.resolve("home"),
            env = mapOf(
                "PATH" to fakeBin.toAbsolutePath().toString(),
                "XDG_CONFIG_HOME" to xdgRoot.resolve("config").toString(),
                "XDG_DATA_HOME" to xdgRoot.resolve("data").toString(),
                "XDG_CACHE_HOME" to xdgRoot.resolve("cache").toString(),
            ),
            workspaceRoot = workspace,
            nativeProbe = {
                Result.success(
                    NativeCoreInfo(
                        version = "0.1.0",
                        abi = "x86_64",
                        is64Bit = true,
                        libraryPath = "/fake/libmorph_native.so",
                    )
                )
            },
        )

        val report = DoctorService().runDiagnostics(env)

        assertTrue(report.isHealthy)
        assertEquals(
            listOf("native-core", "abi-64bit", "jvm", "adb", "xdg-dirs", "dependency-locks"),
            report.checks.map { it.id }
        )
        assertTrue(report.checks.all { it.status == CheckStatus.PASS })
    }

    @Test
    fun `treats missing adb as warning without failing overall health`(@TempDir tempDir: Path) {
        val emptyBin = Files.createDirectories(tempDir.resolve("empty-bin"))
        val workspace = createLockedWorkspace(tempDir.resolve("workspace"))

        val env = DoctorEnvironment(
            osArch = "amd64",
            javaVersion = "21.0.2",
            javaFeatureVersion = 21,
            userHome = tempDir.resolve("home"),
            env = mapOf("PATH" to emptyBin.toAbsolutePath().toString()),
            workspaceRoot = workspace,
            nativeProbe = {
                Result.success(NativeCoreInfo("0.1.0", "x86_64", true, "/fake/libmorph_native.so"))
            },
        )

        val report = DoctorService().runDiagnostics(env)

        assertTrue(report.isHealthy)
        val adbCheck = report.checks.first { it.id == "adb" }
        assertEquals(CheckStatus.WARN, adbCheck.status)
        assertTrue("ANDROID_HOME" in adbCheck.summary, adbCheck.summary)
    }

    @Test
    fun `fails health when native core fails to load or architecture is 32-bit or JVM is below 21`(@TempDir tempDir: Path) {
        val workspace = tempDir.resolve("unlocked-workspace")
        Files.createDirectories(workspace)

        val env = DoctorEnvironment(
            osArch = "arm",
            javaVersion = "17.0.9",
            javaFeatureVersion = 17,
            userHome = tempDir.resolve("home"),
            env = emptyMap(),
            workspaceRoot = workspace,
            nativeProbe = { Result.failure(UnsatisfiedLinkError("missing libmorph_native.so")) },
        )

        val report = DoctorService().runDiagnostics(env)

        assertFalse(report.isHealthy)
        assertEquals(CheckStatus.FAIL, report.checks.first { it.id == "native-core" }.status)
        assertEquals(CheckStatus.FAIL, report.checks.first { it.id == "abi-64bit" }.status)
        assertEquals(CheckStatus.FAIL, report.checks.first { it.id == "jvm" }.status)
        assertEquals(CheckStatus.FAIL, report.checks.first { it.id == "dependency-locks" }.status)
    }

    private fun createLockedWorkspace(root: Path): Path {
        Files.createDirectories(root.resolve("gradle"))
        Files.createDirectories(root.resolve("morph-native"))
        Files.writeString(
            root.resolve("gradle/verification-metadata.xml"),
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
              <components>
                <component group="org.example" name="demo" version="1.0.0">
                  <artifact name="demo-1.0.0.jar">
                    <sha256 value="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"/>
                  </artifact>
                </component>
              </components>
            </verification-metadata>
            """.trimIndent()
        )
        Files.writeString(
            root.resolve("morph-native/Cargo.lock"),
            """
            version = 4
            [[package]]
            name = "jni"
            version = "0.21.1"
            checksum = "abcdef0123456789"
            """.trimIndent()
        )
        return root
    }
}
