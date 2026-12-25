package app.morph.cli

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
        val rest = args.drop(1)
        return try {
            when (subcommand) {
                "keygen" -> runKeygen(rest)
                "add" -> runAdd(rest)
                "list" -> runList(rest)
                "remove" -> runRemove(rest)
                else -> {
                    err.println("Unknown keyring subcommand: $subcommand")
                    printUsage(err)
                    2
                }
            }
        } catch (e: IllegalArgumentException) {
            err.println("Error: ${e.message}")
            2
        } catch (e: NoSuchElementException) {
            err.println("Error: ${e.message}")
            1
        } catch (e: Exception) {
            err.println("Error: ${e.message ?: e::class.simpleName}")
            1
        }
    }

    private fun runKeygen(args: List<String>): Int {
        var asJson = false
        var outKeyPath: Path? = null
        val positional = mutableListOf<String>()

        var i = 0
        while (i < args.size) {
            when (val arg = args[i]) {
                "--json" -> asJson = true
                "--out-key" -> {
                    require(i + 1 < args.size) { "--out-key requires a file path" }
                    outKeyPath = Path.of(args[++i])
                }
                else -> {
                    require(!arg.startsWith("-")) { "Unknown option for keyring keygen: $arg" }
                    positional.add(arg)
                }
            }
            i++
        }

        require(positional.size == 1) { "Usage: morph-cli keyring keygen <id> [--out-key <path>] [--json]" }
        val result = storeProvider().keygen(positional[0], outKeyPath)

        if (asJson) {
            out.println(
                "{" +
                    "\"id\":\"${escapeJson(result.entry.id)}\"," +
                    "\"publicKeyHex\":\"${escapeJson(result.entry.publicKeyHex)}\"," +
                    "\"fingerprintSha256\":\"${escapeJson(result.entry.fingerprintSha256)}\"," +
                    "\"addedAt\":\"${escapeJson(result.entry.addedAt)}\"," +
                    "\"privateKeyPath\":\"${escapeJson(result.privateKeyPath.toString())}\"" +
                    "}"
            )
        } else {
            out.println("Generated Ed25519 keypair '${result.entry.id}'")
            out.println("  Public key (hex): ${result.entry.publicKeyHex}")
            out.println("  SHA-256         : ${result.entry.fingerprintSha256}")
            out.println("  Private key     : ${result.privateKeyPath} (0600)")
        }
        return 0
    }

    private fun runAdd(args: List<String>): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        for (arg in args) {
            when {
                arg == "--json" -> asJson = true
                arg.startsWith("-") -> throw IllegalArgumentException("Unknown option for keyring add: $arg")
                else -> positional.add(arg)
            }
        }

        require(positional.size == 2) { "Usage: morph-cli keyring add <id> <public-key-hex> [--json]" }
        val entry = storeProvider().add(positional[0], positional[1])
        if (asJson) {
            out.println(formatEntryJson(entry))
        } else {
            out.println("Added trusted Ed25519 key '${entry.id}' (sha256=${entry.fingerprintSha256})")
        }
        return 0
    }

    private fun runList(args: List<String>): Int {
        var asJson = false
        for (arg in args) {
            if (arg == "--json") {
                asJson = true
            } else {
                throw IllegalArgumentException("Unknown option for keyring list: $arg")
            }
        }

        val entries = storeProvider().list()
        if (asJson) {
            val items = entries.joinToString(",") { formatEntryJson(it) }
            out.println("{\"keys\":[$items]}")
        } else if (entries.isEmpty()) {
            out.println("Trusted Keyring is empty.")
        } else {
            out.println("Trusted Keyring (${entries.size}):")
            for (entry in entries) {
                out.println("  ${entry.id}  sha256=${entry.fingerprintSha256}  pub=${entry.publicKeyHex}")
            }
        }
        return 0
    }

    private fun runRemove(args: List<String>): Int {
        var asJson = false
        val positional = mutableListOf<String>()
        for (arg in args) {
            when {
                arg == "--json" -> asJson = true
                arg.startsWith("-") -> throw IllegalArgumentException("Unknown option for keyring remove: $arg")
                else -> positional.add(arg)
            }
        }

        require(positional.size == 1) { "Usage: morph-cli keyring remove <id-or-fingerprint> [--json]" }
        val removed = storeProvider().remove(positional[0])
        if (asJson) {
            out.println("{\"removed\":true,\"key\":${formatEntryJson(removed)}}")
        } else {
            out.println("Removed trusted key '${removed.id}' (sha256=${removed.fingerprintSha256})")
        }
        return 0
    }

    private fun formatEntryJson(entry: TrustedKeyEntry): String {
        return "{" +
            "\"id\":\"${escapeJson(entry.id)}\"," +
            "\"publicKeyHex\":\"${escapeJson(entry.publicKeyHex)}\"," +
            "\"fingerprintSha256\":\"${escapeJson(entry.fingerprintSha256)}\"," +
            "\"addedAt\":\"${escapeJson(entry.addedAt)}\"" +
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
