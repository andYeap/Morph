package app.morph.patcher.supplychain

import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties
import kotlin.test.assertEquals

class GradleWrapperPinTest {
    @Test
    fun `the wrapper pins the official checksum of its Gradle distribution`() {
        val root = Path.of(System.getProperty("morph.workspace.root"))
        val properties = Properties().apply {
            Files.newInputStream(root.resolve("gradle/wrapper/gradle-wrapper.properties")).use(::load)
        }
        assertEquals(
            "https://services.gradle.org/distributions/gradle-8.14-bin.zip",
            properties.getProperty("distributionUrl"),
        )
        // https://services.gradle.org/distributions/gradle-8.14-bin.zip.sha256
        assertEquals(
            "61ad310d3c7d3e5da131b76bbf22b5a4c0786e9d892dae8c1658d4b484de3caa",
            properties.getProperty("distributionSha256Sum"),
        )
    }
}
