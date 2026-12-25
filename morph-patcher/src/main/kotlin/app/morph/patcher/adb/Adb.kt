package app.morph.patcher.adb

import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/** Finds the `adb` binary and checks whether its server socket is listening. */
object Adb {
    const val DEFAULT_SERVER_PORT: Int = 5037
    private val EXECUTABLE_NAMES = listOf("adb", "adb.exe")

    /** Kalimat untuk hasil [locate] yang kosong. */
    const val NOT_FOUND: String = "not found on PATH or under ANDROID_HOME/platform-tools"

    /** `PATH` first, then `platform-tools` of `ANDROID_HOME` or `ANDROID_SDK_ROOT`. */
    fun locate(env: Map<String, String>): File? {
        val directories = env["PATH"].orEmpty().split(File.pathSeparatorChar).filter { it.isNotBlank() }.map(::File) +
            listOfNotNull(env["ANDROID_HOME"], env["ANDROID_SDK_ROOT"])
                .filter { it.isNotBlank() }
                .map { File(it, "platform-tools") }
        return directories.asSequence()
            .flatMap { directory -> EXECUTABLE_NAMES.asSequence().map { File(directory, it) } }
            .firstOrNull { it.isFile && it.canExecute() }
            ?.absoluteFile
    }

    /** `ANDROID_ADB_SERVER_PORT`, the variable `adb` itself reads, or 5037. */
    fun serverPort(env: Map<String, String>): Int =
        env["ANDROID_ADB_SERVER_PORT"]?.toIntOrNull()?.takeIf { it in 1..65535 } ?: DEFAULT_SERVER_PORT

    fun isServerListening(port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 500) }
        true
    } catch (e: java.io.IOException) {
        false
    }

    data class CommandResult(val exitCode: Int, val output: String)

    /** Runs `adb` without a shell; standard output and error are captured together. */
    fun run(
        adb: File,
        arguments: List<String>,
        env: Map<String, String>,
        timeoutSeconds: Long = 600,
    ): CommandResult {
        val log: Path = Files.createTempFile("morph-adb-", ".log")
        try {
            val builder = ProcessBuilder(listOf(adb.path) + arguments).redirectErrorStream(true).redirectOutput(log.toFile())
            builder.environment().putAll(env)
            val process = builder.start()
            process.outputStream.close()
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                throw IllegalStateException("adb did not finish within $timeoutSeconds seconds")
            }
            return CommandResult(process.exitValue(), String(Files.readAllBytes(log), Charsets.UTF_8))
        } finally {
            Files.deleteIfExists(log)
        }
    }
}
