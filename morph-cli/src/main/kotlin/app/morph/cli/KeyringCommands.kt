package app.morph.cli

import app.morph.patcher.bundle.jsonString
import app.morph.patcher.keyring.TrustedKeyEntry
import app.morph.patcher.keyring.TrustedKeyringStore
import java.io.PrintStream
import java.nio.file.Path

internal class KeyringCommands(
    private val storeProvider: () -> TrustedKeyringStore,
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
                "keygen" -> runKeygen(rest)
                "add" -> runAdd(rest)
                "list" -> runList(rest)
                "remove" -> runRemove(rest)
                else -> {
                    err.line("Unknown keyring subcommand: $subcommand")
                    printUsage(err)
                    2
                }
            }
        }
    }

    /** Membaca `--json` dan argumen posisional; [option] menangani opsi lain milik subcommand. */
    private fun parse(args: Args, command: String, option: (String) -> Boolean = { false }): Pair<Boolean, List<String>> {
        var asJson = false
        val positional = mutableListOf<String>()
        while (args.hasNext()) {
            val arg = args.next()
            when {
                arg == "--json" -> asJson = true
                option(arg) -> Unit
                arg.startsWith("-") -> throw UsageException("Unknown option for keyring $command: $arg")
                else -> positional += arg
            }
        }
        return asJson to positional
    }

    private fun runKeygen(args: Args): Int {
        var outKeyPath: Path? = null
        val (asJson, positional) = parse(args, "keygen") { arg ->
            (arg == "--out-key").also { if (it) outKeyPath = Path.of(args.value(arg)) }
        }

        require(positional.size == 1) { "Usage: morph-cli keyring keygen <id> [--out-key <path>] [--json]" }
        val result = storeProvider().keygen(positional[0], outKeyPath)

        if (asJson) {
            out.println(
                "{" +
                    "\"id\":${jsonString(result.entry.id)}," +
                    "\"publicKeyHex\":${jsonString(result.entry.publicKeyHex)}," +
                    "\"fingerprintSha256\":${jsonString(result.entry.fingerprintSha256)}," +
                    "\"addedAt\":${jsonString(result.entry.addedAt)}," +
                    "\"privateKeyPath\":${jsonString(result.privateKeyPath.toString())}" +
                    "}"
            )
        } else {
            out.line("Generated Ed25519 keypair '${result.entry.id}'")
            out.line("  Public key (hex): ${result.entry.publicKeyHex}")
            out.line("  SHA-256         : ${result.entry.fingerprintSha256}")
            out.line("  Private key     : ${result.privateKeyPath} (0600)")
        }
        return 0
    }

    private fun runAdd(args: Args): Int {
        val (asJson, positional) = parse(args, "add")

        require(positional.size == 2) { "Usage: morph-cli keyring add <id> <public-key-hex> [--json]" }
        val entry = storeProvider().add(positional[0], positional[1])
        if (asJson) {
            out.println(formatEntryJson(entry))
        } else {
            out.line("Added trusted Ed25519 key '${entry.id}' (sha256=${entry.fingerprintSha256})")
        }
        return 0
    }

    private fun runList(args: Args): Int {
        val (asJson, positional) = parse(args, "list")
        require(positional.isEmpty()) { "Usage: morph-cli keyring list [--json]" }

        val entries = storeProvider().list()
        if (asJson) {
            val items = entries.joinToString(",") { formatEntryJson(it) }
            out.println("{\"keys\":[$items]}")
        } else if (entries.isEmpty()) {
            out.line("Trusted Keyring is empty.")
        } else {
            out.line("Trusted Keyring (${entries.size}):")
            for (entry in entries) {
                out.line("  ${entry.id}  sha256=${entry.fingerprintSha256}  pub=${entry.publicKeyHex}")
            }
        }
        return 0
    }

    private fun runRemove(args: Args): Int {
        val (asJson, positional) = parse(args, "remove")

        require(positional.size == 1) { "Usage: morph-cli keyring remove <id-or-fingerprint> [--json]" }
        val removed = storeProvider().remove(positional[0])
        if (asJson) {
            out.println("{\"removed\":true,\"key\":${formatEntryJson(removed)}}")
        } else {
            out.line("Removed trusted key '${removed.id}' (sha256=${removed.fingerprintSha256})")
        }
        return 0
    }

    private fun formatEntryJson(entry: TrustedKeyEntry): String {
        return "{" +
            "\"id\":${jsonString(entry.id)}," +
            "\"publicKeyHex\":${jsonString(entry.publicKeyHex)}," +
            "\"fingerprintSha256\":${jsonString(entry.fingerprintSha256)}," +
            "\"addedAt\":${jsonString(entry.addedAt)}" +
            "}"
    }

    private fun printUsage(stream: PrintStream = out) {
        stream.println("Usage: morph-cli keyring <subcommand> [options]")
        stream.println()
        stream.println("Subcommands:")
        stream.println("  keygen <id> [--out-key <path>] [--json]    Generate Ed25519 keypair and trust its public key")
        stream.println("  add <id> <public-key-hex> [--json]         Add a trusted Ed25519 public key (64 hex chars)")
        stream.println("  list [--json]                              List trusted Ed25519 public keys")
        stream.println("  remove <id-or-fingerprint> [--json]        Remove a key from the Trusted Keyring")
    }
}
