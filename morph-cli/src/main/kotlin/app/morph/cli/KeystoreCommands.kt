package app.morph.cli

import app.morph.patcher.bundle.jsonString
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keystore.KeyAlgorithm
import app.morph.patcher.keystore.KeystoreInfo
import java.io.InputStream
import java.io.PrintStream
import java.nio.file.Path

internal class KeystoreCommands(
    private val vaultProvider: () -> DeviceKeystoreVault,
    private val envProvider: () -> Map<String, String>,
    private val stdin: InputStream,
    private val out: PrintStream,
    private val err: PrintStream,
) {
    fun execute(args: List<String>): Int {
        if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
            printUsage()
            return 0
        }

        val subcommand = args[0]
        val rest = Args(args.drop(1))
        return runCommand(err, ::printUsage) {
            when (subcommand) {
                "init" -> runInit(rest)
                "info" -> runInfo(rest)
                "export" -> runExport(rest)
                "verify" -> runVerify(rest)
                else -> {
                    err.line("Unknown keystore subcommand: $subcommand")
                    printUsage(err)
                    2
                }
            }
        }
    }

    private fun runInit(args: Args): Int {
        var asJson = false
        var force = false
        var alias = DeviceKeystoreVault.DEFAULT_ALIAS
        var algorithm = KeyAlgorithm.RSA
        val passOpts = PassphraseOptions()

        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--json" -> asJson = true
                "--force" -> force = true
                "--alias" -> alias = args.value(arg)
                "--algorithm" -> algorithm = KeyAlgorithm.parse(args.value(arg))
                else -> if (!passOpts.tryConsume(arg, args)) {
                    throw UsageException("Unknown option for keystore init: $arg")
                }
            }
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
                out.line("Initialized unique Device Keystore Vault")
                printInfoLines(info)
            }
            0
        } finally {
            passphrase.fill('\u0000')
        }
    }

    private fun runInfo(args: Args): Int {
        var asJson = false
        var vaultPath: Path? = null
        val passOpts = PassphraseOptions()

        while (args.hasNext()) {
            when (val arg = args.next()) {
                "--json" -> asJson = true
                "--vault" -> vaultPath = Path.of(args.value(arg))
                else -> if (!passOpts.tryConsume(arg, args)) {
                    throw UsageException("Unknown option for keystore info: $arg")
                }
            }
        }

        val passphrase = resolvePassphrase(passOpts, required = false)
        return try {
            val info = vaultProvider().info(targetPath = vaultPath, passphrase = passphrase)
            if (asJson) {
                out.println(formatInfoJson(info))
            } else {
                out.line("Device Keystore Vault Info")
                printInfoLines(info)
            }
            0
        } finally {
            passphrase?.fill('\u0000')
        }
    }

    private fun runExport(args: Args): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        val passOpts = PassphraseOptions()
        val exportPassOpts = PassphraseOptions(prefix = "--export-passphrase")

        while (args.hasNext()) {
            val arg = args.next()
            when {
                arg == "--json" -> asJson = true
                passOpts.tryConsume(arg, args) || exportPassOpts.tryConsume(arg, args) -> Unit
                arg.startsWith("-") -> throw UsageException("Unknown option for keystore export: $arg")
                else -> positional += arg
            }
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
                        "\"outputPath\":${jsonString(result.outputPath.toString())}," +
                        "\"installationId\":${jsonString(result.installationId)}," +
                        "\"certificateSha256\":${jsonString(result.certificateSha256)}," +
                        "\"fileSizeBytes\":${result.fileSizeBytes}" +
                        "}"
                )
            } else {
                out.line("Exported encrypted Device Keystore Vault backup")
                out.line("  Output         : ${result.outputPath} (0600)")
                out.line("  Installation ID: ${result.installationId}")
                out.line("  Cert SHA-256   : ${result.certificateSha256}")
                out.line("  Size           : ${result.fileSizeBytes} bytes")
            }
            0
        } finally {
            passphrase.fill('\u0000')
            exportPass?.fill('\u0000')
        }
    }

    private fun runVerify(args: Args): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        val passOpts = PassphraseOptions()

        while (args.hasNext()) {
            val arg = args.next()
            when {
                arg == "--json" -> asJson = true
                passOpts.tryConsume(arg, args) -> Unit
                arg.startsWith("-") -> throw UsageException("Unknown option for keystore verify: $arg")
                else -> positional += arg
            }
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
                out.line("Device Keystore Vault verification: VALID")
                printInfoLines(result.info)
            }
            0
        } finally {
            passphrase.fill('\u0000')
        }
    }

    private fun resolvePassphrase(
        opts: PassphraseOptions,
        required: Boolean,
        allowDefaultEnv: Boolean = true,
    ): CharArray? = resolvePassphrase(opts, required, envProvider, stdin, allowDefaultEnv)

    private fun printInfoLines(info: KeystoreInfo) {
        out.line("  Vault path     : ${info.vaultPath}")
        out.line("  Installation ID: ${info.installationId}")
        out.line("  Alias          : ${info.alias}")
        out.line("  Algorithm      : ${info.algorithm}")
        out.line("  Subject        : ${info.subject}")
        out.line("  Cert SHA-256   : ${info.certificateSha256}")
        out.line("  Created at     : ${info.createdAt}")
        out.line("  Permissions    : ${if (info.permissions0600) "0600 (OK)" else "NON-0600 (WARN)"}")
    }

    private fun formatInfoJson(info: KeystoreInfo): String {
        return "{" +
            "\"vaultPath\":${jsonString(info.vaultPath.toString())}," +
            "\"installationId\":${jsonString(info.installationId)}," +
            "\"alias\":${jsonString(info.alias)}," +
            "\"algorithm\":${jsonString(info.algorithm)}," +
            "\"subject\":${jsonString(info.subject)}," +
            "\"certificateSha256\":${jsonString(info.certificateSha256)}," +
            "\"createdAt\":${jsonString(info.createdAt)}," +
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
