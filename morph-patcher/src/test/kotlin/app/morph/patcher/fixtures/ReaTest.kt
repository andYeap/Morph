package app.morph.patcher.fixtures

import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ReaTest {

    private fun executable(file: Path): Path {
        Files.createDirectories(file.parent)
        Files.writeString(file, "#!/bin/sh\n")
        file.toFile().setExecutable(true)
        return file
    }

    @Test
    fun `REA is found through MORPH_REA_BIN, then PATH, then the home directory`(@TempDir dir: Path) {
        val explicit = executable(dir.resolve("explicit/rea"))
        val onPath = executable(dir.resolve("bin/rea"))
        val inHome = executable(dir.resolve("home/.local/bin/rea"))
        val path = mapOf("PATH" to "${dir.resolve("kosong")}:${onPath.parent}")

        assertEquals(explicit, Rea.locate(path + ("MORPH_REA_BIN" to "$explicit"), dir.resolve("home")))
        assertEquals(onPath, Rea.locate(path, dir.resolve("home")))
        assertEquals(inHome, Rea.locate(emptyMap(), dir.resolve("home")))
    }

    @Test
    fun `a missing REA fails loudly instead of skipping the witness`(@TempDir dir: Path) {
        val failure = assertFailsWith<IllegalStateException> { Rea.locate(emptyMap(), dir) }
        assertTrue("MORPH_REA_BIN" in failure.message!!, failure.message)

        val wrong = mapOf("MORPH_REA_BIN" to "${dir.resolve("tidak-ada")}")
        executable(dir.resolve(".local/bin/rea"))
        assertFailsWith<IllegalStateException> { Rea.locate(wrong, dir) }
    }
}
