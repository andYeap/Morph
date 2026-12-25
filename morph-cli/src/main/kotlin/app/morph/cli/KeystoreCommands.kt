package app.morph.cli

import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keystore.KeyAlgorithm
import app.morph.patcher.keystore.KeystoreInfo
import app.morph.patcher.keystore.PublicTestKeyRejectedException
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

internal class KeystoreCommands(
    private val vaultProvider: () -> DeviceKeystoreVault,
    private val envProvider: () -> Map<String, String>,
    private val stdin: InputStream,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    companion object {
        const val DEFAULT_PASSPHRASE_ENV: String = "MORPH_VAULT_PASSPHRASE"
    }

    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage()
            return 0
        }

        val subcommand = args[0]
        val rest = args.drop(1)
        return try {
            when (subcommand) {
                "init" -> runInit(rest)
                "info" -> runInfo(rest)
                "export" -> runExport(rest)
                "verify" -> runVerify(rest)
                else -> {
                    err.println("Unknown keystore subcommand: $subcommand")
                    printUsage(err)
                    2
                }
            }
        } catch (e: PublicTestKeyRejectedException) {
            err.println("Security Error: ${e.message}")
            1
        } catch (e: SecurityException) {
            err.println("Security Error: ${e.message}")
            1
        } catch (e: IllegalArgumentException) {
            err.println("Error: ${e.message}")
            2
        } catch (e: Exception) {
            err.println("Error: ${e.message ?: e::class.simpleName}")
            1
        }
    }

    private fun runInit(args: List<String>): Int {
        var asJson = false
        var force = false
        var alias = DeviceKeystoreVault.DEFAULT_ALIAS
        var algorithm = KeyAlgorithm.RSA
        val passOpts = PassphraseOptions()

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--json" -> asJson = true
                "--force" -> force = true
                "--alias" -> {
                    require(i + 1 < args.size) { "--alias requires a value" }
                    alias = args[++i]
                }
                "--algorithm" -> {
                    require(i + 1 < args.size) { "--algorithm requires RSA or EC" }
                    algorithm = KeyAlgorithm.parse(args[++i])
                }
                else -> {
                    val consumed = passOpts.tryConsume(args, i)
                    if (consumed > 0) {
                        i += consumed - 1
                    } else {
                        throw IllegalArgumentException("Unknown option for keystore init: $arg")
                    }
                }
            }
            i++
        }

        val passphrase = resolvePassphrase(passOpts, required = true)!!
        return try {
            val info = vaultProvider().init(
                passphrase = passphrase,
                alias = alias,
                algorithm = algorithm,
                force = force,
            )
            if (asJson) {
                out.println(formatInfoJson(info))
            } else {
                out.println("Initialized unique Device Keystore Vault")
                printInfoLines(info)
            }
            0
        } finally {
            passphrase.fill('\u0000')
        }
    }

    private fun runInfo(args: List<String>): Int {
        var asJson = false
        var vaultPath: Path? = null
        val passOpts = PassphraseOptions()

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--json" -> asJson = true
                "--vault" -> {
                    require(i + 1 < args.size) { "--vault requires a file path" }
                    vaultPath = Path.of(args[++i])
                }
                else -> {
                    val consumed = passOpts.tryConsume(args, i)
                    if (consumed > 0) {
                        i += consumed - 1
                    } else {
                        throw IllegalArgumentException("Unknown option for keystore info: $arg")
                    }
                }
            }
            i++
        }

        val passphrase = resolvePassphrase(passOpts, required = false)
        return try {
            val info = vaultProvider().info(targetPath = vaultPath, passphrase = passphrase)
            if (asJson) {
                out.println(formatInfoJson(info))
            } else {
                out.println("Device Keystore Vault Info")
                printInfoLines(info)
            }
            0
        } finally {
            passphrase?.fill('\u0000')
        }
    }

    private fun runExport(args: List<String>): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        val passOpts = PassphraseOptions()
        val exportPassOpts = PassphraseOptions(prefix = "--export-passphrase")

        var i = 0
        while (i < args.size) {
            val arg = args[i]
            when {
                arg == "--json" -> asJson = true
                passOpts.tryConsume(args, i).also { if (it > 0) i += it - 1 } > 0 -> {}
                exportPassOpts.tryConsume(args, i).also { if (it > 0) i += it - 1 } > 0 -> {}
                arg.startsWith("-") -> throw IllegalArgumentException("Unknown option for keystore export: $arg")
                else -> positional.add(arg)
            }
            i++
        }

        require(positional.size == 1) { "Usage: morph-cli keystore export <output-path> [passphrase options] [--json]" }
        val passphrase = resolvePassphrase(passOpts, required = true)!!
        val exportPass = resolvePassphrase(exportPassOpts, required = false, allowDefaultEnv = false)

        return try {
            val result = vaultProvider().export(
                passphrase = passphrase,
                outputPath = Path.of(positional[0]),
                exportPassphrase = exportPass ?: passphrase,
            )
            if (asJson) {
                out.println(
                    "{" +
                        "\"outputPath\":\"${escapeJson(result.outputPath.toString())}\"," +
                        "\"installationId\":\"${escapeJson(result.installationId)}\"," +
                        "\"certificateSha256\":\"${escapeJson(result.certificateSha256)}\"," +
                        "\"fileSizeBytes\":${result.fileSizeBytes}" +
                        "}"
                )
            } else {
                out.println("Exported encrypted Device Keystore Vault backup")
                out.println("  Output         : ${result.outputPath} (0600)")
                out.println("  Installation ID: ${result.installationId}")
                out.println("  Cert SHA-256   : ${result.certificateSha256}")
                out.println("  Size           : ${result.fileSizeBytes} bytes")
            }
            0
        } finally {
            passphrase.fill('\u0000')
            exportPass?.fill('\u0000')
        }
    }

    private fun runVerify(args: List<String>): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        val passOpts = PassphraseOptions()

        var i = 0
        while (i < args.size) {
            val arg = args[i]
            when {
                arg == "--json" -> asJson = true
                passOpts.tryConsume(args, i).also { if (it > 0) i += it - 1 } > 0 -> {}
                arg.startsWith("-") -> throw IllegalArgumentException("Unknown option for keystore verify: $arg")
                else -> positional.add(arg)
            }
            i++
        }

        require(positional.size <= 1) { "Usage: morph-cli keystore verify [<vault-path>] [passphrase options] [--json]" }
        val targetPath = positional.firstOrNull()?.let { Path.of(it) }
        val passphrase = resolvePassphrase(passOpts, required = true)!!

        return try {
            val result = vaultProvider().verify(passphrase = passphrase, targetPath = targetPath)
            if (asJson) {
                out.println(
                    "{" +
                        "\"valid\":${result.valid}," +
                        "\"permissions0600\":${result.permissions0600}," +
                        "\"info\":${formatInfoJson(result.info)}" +
                        "}"
                )
            } else {
                out.println("Device Keystore Vault verification: VALID")
                printInfoLines(result.info)
            }
            0
        } finally {
            passphrase.fill('\u0000')
        }
    }

    private class PassphraseOptions(private val prefix: String = "--passphrase") {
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

    private fun resolvePassphrase(
        opts: PassphraseOptions,
        required: Boolean,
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

    private fun printInfoLines(info: KeystoreInfo) {
        out.println("  Vault path     : ${info.vaultPath}")
        out.println("  Installation ID: ${info.installationId}")
        out.println("  Alias          : ${info.alias}")
        out.println("  Algorithm      : ${info.algorithm}")
        out.println("  Subject        : ${info.subject}")
        out.println("  Cert SHA-256   : ${info.certificateSha256}")
        out.println("  Created at     : ${info.createdAt}")
        out.println("  Permissions    : ${if (info.permissions0600) "0600 (OK)" else "NON-0600 (WARN)"}")
    }

    private fun formatInfoJson(info: KeystoreInfo): String {
        return "{" +
            "\"vaultPath\":\"${escapeJson(info.vaultPath.toString())}\"," +
            "\"installationId\":\"${escapeJson(info.installationId)}\"," +
            "\"alias\":\"${escapeJson(info.alias)}\"," +
            "\"algorithm\":\"${escapeJson(info.algorithm)}\"," +
            "\"subject\":\"${escapeJson(info.subject)}\"," +
            "\"certificateSha256\":\"${escapeJson(info.certificateSha256)}\"," +
            "\"createdAt\":\"${escapeJson(info.createdAt)}\"," +
            "\"permissions0600\":${info.permissions0600}" +
            "}"
    }

    private fun printUsage(stream: PrintStream = out) {
        stream.println("Usage: morph-cli keystore <subcommand> [options]")
        stream.println()
        stream.println("Subcommands:")
        stream.println("  init [--alias <name>] [--algorithm <RSA|EC>] [--force] [passphrase opts] [--json]")
        stream.println("  info [--vault <path>] [passphrase opts] [--json]")
        stream.println("  export <output-path> [passphrase opts] [--export-passphrase-*] [--json]")
        stream.println("  verify [<vault-path>] [passphrase opts] [--json]")
        stream.println()
        stream.println("Passphrase options:")
        stream.println("  --passphrase-file <path>   Read passphrase from file")
        stream.println("  --passphrase-env <VAR>     Read passphrase from environment variable")
        stream.println("  --passphrase-stdin         Read passphrase from standard input")
        stream.println("  --passphrase <value>       Passphrase directly (prefer env/file/stdin in scripts)")
        stream.println("  (Default fallback env: $DEFAULT_PASSPHRASE_ENV)")
    }
}
