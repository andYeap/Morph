package app.morph.cli

import java.io.PrintStream

/**
 * Teks dari file, perangkat, dan kode Patch tidak tepercaya. Karakter kontrol dan karakter format tak
 * terlihat, termasuk bidirectional override, tidak pernah sampai ke terminal.
 */
internal fun printable(text: String): String = buildString(text.length) {
    for (ch in text) {
        append(if (ch.isISOControl() || ch.category == CharCategory.FORMAT) '?' else ch)
    }
}

/** Setiap baris keluaran untuk manusia lewat [printable]; JSON di-escape oleh encoder-nya. */
internal fun PrintStream.line(text: String = "") = println(printable(text))

internal fun StringBuilder.line(text: String = "") {
    appendLine(printable(text))
}

/** Baris perintahnya sendiri yang salah. */
internal class UsageException(message: String) : IllegalArgumentException(message)

/** Menelusuri argumen satu command. */
internal class Args(private val args: List<String>) {
    private var index = 0

    fun hasNext(): Boolean = index < args.size

    fun next(): String = args[index++]

    /** Nilai untuk [option]. Yang berawalan `--` adalah opsi berikutnya, bukan nilai. */
    fun value(option: String): String {
        val value = args.getOrNull(index)?.takeUnless { it.startsWith("--") }
            ?: throw UsageException("$option requires a value")
        index++
        return value
    }
}

/**
 * Satu-satunya tempat kegagalan diubah menjadi exit code: 2 untuk argumen tidak valid, 1 untuk
 * penolakan atau operasi yang gagal.
 */
internal inline fun runCommand(err: PrintStream, usage: (PrintStream) -> Unit, block: () -> Int): Int = try {
    block()
} catch (e: UsageException) {
    err.line("Error: ${e.message}")
    usage(err)
    2
} catch (e: Exception) {
    val label = if (e is SecurityException) "Security Error" else "Error"
    err.line("$label: ${e.message ?: e.javaClass.simpleName}")
    exitCodeFor(e)
}

internal fun exitCodeFor(e: Exception): Int = if (e is IllegalArgumentException) 2 else 1
