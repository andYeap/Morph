package app.morph.cli

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

internal const val DEFAULT_PASSPHRASE_ENV: String = "MORPH_VAULT_PASSPHRASE"

internal class PassphraseOptions(private val prefix: String = "--passphrase") {
    var direct: String? = null
    var envVar: String? = null
    var filePath: Path? = null
    var fromStdin: Boolean = false

    fun hasExplicitSource(): Boolean =
        direct != null || envVar != null || filePath != null || fromStdin

    fun tryConsume(args: List<String>, index: Int): Int {
        return when (args[index]) {
            prefix -> {
                require(index + 1 < args.size) { "$prefix requires a value" }
                direct = args[index + 1]
                2
            }
            "$prefix-env" -> {
                require(index + 1 < args.size) { "$prefix-env requires an environment variable name" }
                envVar = args[index + 1]
                2
            }
            "$prefix-file" -> {
                require(index + 1 < args.size) { "$prefix-file requires a file path" }
                filePath = Path.of(args[index + 1])
                2
            }
            "$prefix-stdin" -> {
                fromStdin = true
                1
            }
            else -> 0
        }
    }
}

internal fun resolvePassphrase(
    opts: PassphraseOptions,
    required: Boolean,
    envProvider: () -> Map<String, String>,
    stdin: InputStream,
    allowDefaultEnv: Boolean = true,
): CharArray? {
    val raw: String? = when {
        opts.filePath != null -> {
            val p = opts.filePath!!
            require(Files.isRegularFile(p)) { "Passphrase file not found: $p" }
            Files.readString(p, StandardCharsets.UTF_8).trimEnd('\r', '\n')
        }
        opts.envVar != null -> {
            envProvider()[opts.envVar!!]
                ?: throw IllegalArgumentException("Environment variable '${opts.envVar}' is not set")
        }
        opts.fromStdin -> {
            BufferedReader(InputStreamReader(stdin, StandardCharsets.UTF_8))
                .readLine()
                ?.trimEnd('\r', '\n')
                ?: ""
        }
        opts.direct != null -> opts.direct
        allowDefaultEnv -> envProvider()[DEFAULT_PASSPHRASE_ENV]
        else -> null
    }

    if (raw.isNullOrEmpty()) {
        if (required) {
            throw IllegalArgumentException(
                "Vault passphrase is required. Provide --passphrase-file, --passphrase-env, --passphrase-stdin, --passphrase, or $DEFAULT_PASSPHRASE_ENV."
            )
        }
        return null
    }
    return raw.toCharArray()
}
