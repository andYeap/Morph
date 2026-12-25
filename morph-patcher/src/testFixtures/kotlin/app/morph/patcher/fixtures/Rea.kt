package app.morph.patcher.fixtures

import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/**
 * Independent binary witness for tests. REA never ships with the client runtime.
 *
 * A missing REA fails the test: a skipped witness looks the same as a passing one.
 */
object Rea {

    fun locate(env: Map<String, String>, home: Path): Path {
        env["MORPH_REA_BIN"]?.takeIf(String::isNotBlank)?.let { configured ->
            return Path.of(configured).also { check(isRunnable(it)) { "MORPH_REA_BIN is not executable: $it" } }
        }
        val onPath = env["PATH"].orEmpty().split(File.pathSeparatorChar).filter(String::isNotBlank)
            .map { Path.of(it, "rea") }
        return onPath.plusElement(home.resolve(".local/bin/rea")).firstOrNull(::isRunnable)
            ?: error("REA CLI not found. Set MORPH_REA_BIN or put `rea` on PATH.")
    }

    /** Runs `rea <args> --json` and returns its stdout. */
    fun run(vararg args: String): String {
        val binary = locate(System.getenv(), Path.of(System.getProperty("user.home")))
        val stdout = Files.createTempFile("rea", ".json")
        val stderr = Files.createTempFile("rea", ".err")
        try {
            val exit = ProcessBuilder(listOf("$binary") + args + "--json")
                .redirectOutput(stdout.toFile()).redirectError(stderr.toFile()).start().waitFor()
            check(exit == 0) {
                "rea ${args.joinToString(" ")} failed (exit=$exit):\n${Files.readString(stdout)}\n${Files.readString(stderr)}"
            }
            return Files.readString(stdout)
        } finally {
            Files.deleteIfExists(stdout)
            Files.deleteIfExists(stderr)
        }
    }

    private fun isRunnable(file: Path) = Files.isRegularFile(file) && Files.isExecutable(file)
}
