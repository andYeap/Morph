package app.morph.nativecore

import java.io.File
import java.nio.file.Path

data class NativeCoreInfo(
    val version: String,
    val abi: String,
    val is64Bit: Boolean,
    val libraryPath: String?,
)

data class RepackSummary(
    val entryCount: Int,
    val soAlignedCount: Int,
    val strippedSignatureEntries: Int,
    val outputSizeBytes: Long,
)

data class SoEntryAlignment(
    val name: String,
    val dataOffset: Long,
    val sizeBytes: Long,
    val stored: Boolean,
    val aligned16k: Boolean,
)

data class ApkAlignmentReport(
    val aligned: Boolean,
    val totalEntries: Int,
    val uncompressedEntries: Int,
    val soEntries: List<SoEntryAlignment>,
    val violations: List<String>,
)

class Ed25519Keypair(
    val privateSeed: ByteArray,
    val publicKey: ByteArray,
) {
    fun zeroize() {
        privateSeed.fill(0)
    }
}

object NativeCoreBridge {
    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeAbi(): String

    @JvmStatic
    external fun nativeGenerateEd25519Keypair(): ByteArray

    @JvmStatic
    external fun nativeEncryptVault(plaintext: ByteArray, passphrase: ByteArray): ByteArray

    @JvmStatic
    external fun nativeDecryptVault(sealed: ByteArray, passphrase: ByteArray): ByteArray

    @JvmStatic
    external fun nativeWriteVaultFile(path: String, plaintext: ByteArray, passphrase: ByteArray)

    @JvmStatic
    external fun nativeReadVaultFile(path: String, passphrase: ByteArray): ByteArray

    @JvmStatic
    external fun nativeRepackApk(inputPath: String, outputPath: String, stripSignatures: Boolean): String

    @JvmStatic
    external fun nativeVerifyApkAlignment(apkPath: String): String

    @JvmStatic
    external fun nativeSignPatchBundle(path: String, secretSeed: ByteArray): String

    @JvmStatic
    external fun nativeVerifyPatchBundle(
        path: String,
        trustedPublicKeysConcat: ByteArray,
        allowUnsignedDev: Boolean,
    ): String

    @JvmStatic
    external fun nativeStripDexClasses(
        dexBytes: ByteArray,
        descriptorsNewline: String,
    ): ByteArray
}

object NativeCore {
    const val LIBRARY_NAME: String = "morph_native"
    const val LIBRARY_PATH_PROPERTY: String = "morph.native.library.path"
    const val LIBRARY_PATH_ENV: String = "MORPH_NATIVE_LIB_PATH"

    private val SUPPORTED_64BIT_ABIS = setOf("x86_64", "arm64-v8a", "aarch64")

    @Volatile
    private var loadedLibraryPath: String? = null

    @Volatile
    private var isLoaded: Boolean = false

    fun probe(explicitLibraryPath: String? = null): NativeCoreInfo {
        ensureLoaded(explicitLibraryPath)
        val version = NativeCoreBridge.nativeVersion()
        val abi = NativeCoreBridge.nativeAbi()
        return NativeCoreInfo(
            version = version,
            abi = abi,
            is64Bit = abi in SUPPORTED_64BIT_ABIS,
            libraryPath = loadedLibraryPath,
        )
    }

    fun generateEd25519Keypair(explicitLibraryPath: String? = null): Ed25519Keypair {
        ensureLoaded(explicitLibraryPath)
        val raw = NativeCoreBridge.nativeGenerateEd25519Keypair()
        try {
            check(raw.size == 64) { "Expected 64-byte Ed25519 keypair from Native Core, got ${raw.size}" }
            return Ed25519Keypair(
                privateSeed = raw.copyOfRange(0, 32),
                publicKey = raw.copyOfRange(32, 64),
            )
        } finally {
            raw.fill(0)
        }
    }

    fun encryptVault(
        plaintext: ByteArray,
        passphrase: ByteArray,
        explicitLibraryPath: String? = null,
    ): ByteArray {
        ensureLoaded(explicitLibraryPath)
        return NativeCoreBridge.nativeEncryptVault(plaintext, passphrase)
    }

    fun decryptVault(
        sealed: ByteArray,
        passphrase: ByteArray,
        explicitLibraryPath: String? = null,
    ): ByteArray {
        ensureLoaded(explicitLibraryPath)
        return NativeCoreBridge.nativeDecryptVault(sealed, passphrase)
    }

    fun writeVaultFile(
        path: Path,
        plaintext: ByteArray,
        passphrase: ByteArray,
        explicitLibraryPath: String? = null,
    ) {
        ensureLoaded(explicitLibraryPath)
        NativeCoreBridge.nativeWriteVaultFile(path.toAbsolutePath().toString(), plaintext, passphrase)
    }

    fun readVaultFile(
        path: Path,
        passphrase: ByteArray,
        explicitLibraryPath: String? = null,
    ): ByteArray {
        ensureLoaded(explicitLibraryPath)
        return NativeCoreBridge.nativeReadVaultFile(path.toAbsolutePath().toString(), passphrase)
    }

    fun repackApk(
        inputPath: Path,
        outputPath: Path,
        stripSignatures: Boolean = true,
        explicitLibraryPath: String? = null,
    ): RepackSummary {
        ensureLoaded(explicitLibraryPath)
        val json = NativeCoreBridge.nativeRepackApk(
            inputPath.toAbsolutePath().toString(),
            outputPath.toAbsolutePath().toString(),
            stripSignatures,
        )
        return parseRepackSummary(json)
    }

    fun verifyApkAlignment(
        apkPath: Path,
        explicitLibraryPath: String? = null,
    ): ApkAlignmentReport {
        ensureLoaded(explicitLibraryPath)
        val json = NativeCoreBridge.nativeVerifyApkAlignment(apkPath.toAbsolutePath().toString())
        return parseAlignmentReport(json)
    }

    fun signPatchBundle(
        path: Path,
        secretSeed: ByteArray,
        explicitLibraryPath: String? = null,
    ): String {
        require(secretSeed.size == 32) { "Ed25519 secret seed must be exactly 32 bytes" }
        ensureLoaded(explicitLibraryPath)
        return NativeCoreBridge.nativeSignPatchBundle(path.toAbsolutePath().toString(), secretSeed)
    }

    fun verifyPatchBundle(
        path: Path,
        trustedPublicKeys: List<ByteArray>,
        allowUnsignedDev: Boolean = false,
        explicitLibraryPath: String? = null,
    ): String {
        ensureLoaded(explicitLibraryPath)
        val concat = ByteArray(trustedPublicKeys.size * 32)
        trustedPublicKeys.forEachIndexed { idx, key ->
            require(key.size == 32) { "Each trusted Ed25519 public key must be 32 bytes" }
            key.copyInto(concat, destinationOffset = idx * 32)
        }
        return NativeCoreBridge.nativeVerifyPatchBundle(
            path.toAbsolutePath().toString(),
            concat,
            allowUnsignedDev,
        )
    }

    /**
     * Strips the given Dalvik class descriptors (e.g. `Lcom/example/Foo;`) in-place from a DEX
     * v35-v40 buffer, compacts `class_defs`, updates `map_list`, and recomputes SHA-1 and Adler-32.
     */
    fun stripDexClasses(
        dexBytes: ByteArray,
        classDescriptors: Collection<String>,
        explicitLibraryPath: String? = null,
    ): ByteArray {
        ensureLoaded(explicitLibraryPath)
        val joined = classDescriptors
            .map(String::trim)
            .filter(String::isNotEmpty)
            .joinToString("\n")
        return NativeCoreBridge.nativeStripDexClasses(dexBytes, joined)
    }

    private fun parseRepackSummary(json: String): RepackSummary {
        return RepackSummary(
            entryCount = extractJsonLong(json, "entryCount").toInt(),
            soAlignedCount = extractJsonLong(json, "soAlignedCount").toInt(),
            strippedSignatureEntries = extractJsonLong(json, "strippedSignatureEntries").toInt(),
            outputSizeBytes = extractJsonLong(json, "outputSizeBytes"),
        )
    }

    private fun parseAlignmentReport(json: String): ApkAlignmentReport {
        val aligned = extractJsonBoolean(json, "aligned")
        val totalEntries = extractJsonLong(json, "totalEntries").toInt()
        val uncompressedEntries = extractJsonLong(json, "uncompressedEntries").toInt()

        val soArrayBody = extractJsonArrayBody(json, "soEntries")
        val soEntries = mutableListOf<SoEntryAlignment>()
        if (soArrayBody.isNotBlank()) {
            val objRegex = Regex("""\{[^}]*\}""")
            for (match in objRegex.findAll(soArrayBody)) {
                val obj = match.value
                soEntries += SoEntryAlignment(
                    name = extractJsonString(obj, "name"),
                    dataOffset = extractJsonLong(obj, "dataOffset"),
                    sizeBytes = extractJsonLong(obj, "sizeBytes"),
                    stored = extractJsonBoolean(obj, "stored"),
                    aligned16k = extractJsonBoolean(obj, "aligned16k"),
                )
            }
        }

        val violArrayBody = extractJsonArrayBody(json, "violations")
        val violations = parseJsonStringArray(violArrayBody)

        return ApkAlignmentReport(
            aligned = aligned,
            totalEntries = totalEntries,
            uncompressedEntries = uncompressedEntries,
            soEntries = soEntries,
            violations = violations,
        )
    }

    private fun parseJsonStringArray(arrayBody: String): List<String> {
        val result = mutableListOf<String>()
        var i = 0
        while (i < arrayBody.length) {
            if (arrayBody[i] == '"') {
                val (value, nextIndex) = readQuotedJsonString(arrayBody, i)
                result.add(value)
                i = nextIndex
            } else {
                i++
            }
        }
        return result
    }

    private fun readQuotedJsonString(src: String, openQuoteIdx: Int): Pair<String, Int> {
        val sb = StringBuilder()
        var i = openQuoteIdx + 1
        while (i < src.length) {
            val ch = src[i]
            if (ch == '\\' && i + 1 < src.length) {
                when (val next = src[i + 1]) {
                    '\\' -> sb.append('\\')
                    '"' -> sb.append('"')
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    't' -> sb.append('\t')
                    else -> sb.append(next)
                }
                i += 2
            } else if (ch == '"') {
                return sb.toString() to (i + 1)
            } else {
                sb.append(ch)
                i++
            }
        }
        return sb.toString() to i
    }

    private fun extractJsonLong(json: String, field: String): Long {
        val match = Regex(""""${Regex.escape(field)}"\s*:\s*(-?\d+)""").find(json)
            ?: error("Malformed Native Core JSON: missing numeric field '$field' in $json")
        return match.groupValues[1].toLong()
    }

    private fun extractJsonBoolean(json: String, field: String): Boolean {
        val match = Regex(""""${Regex.escape(field)}"\s*:\s*(true|false)""").find(json)
            ?: error("Malformed Native Core JSON: missing boolean field '$field' in $json")
        return match.groupValues[1].toBooleanStrict()
    }

    private fun extractJsonString(json: String, field: String): String {
        val keyMatch = Regex(""""${Regex.escape(field)}"\s*:\s*"""").find(json)
            ?: error("Malformed Native Core JSON: missing string field '$field' in $json")
        val openQuoteIdx = keyMatch.range.last
        return readQuotedJsonString(json, openQuoteIdx).first
    }

    private fun extractJsonArrayBody(json: String, field: String): String {
        val keyRegex = Regex(""""${Regex.escape(field)}"\s*:\s*\[""")
        val match = keyRegex.find(json)
            ?: error("Malformed Native Core JSON: missing array field '$field' in $json")
        var depth = 1
        var i = match.range.last + 1
        val start = i
        var inString = false
        var escaped = false
        while (i < json.length && depth > 0) {
            val ch = json[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                }
            } else {
                when (ch) {
                    '"' -> inString = true
                    '[' -> depth++
                    ']' -> depth--
                }
            }
            i++
        }
        return json.substring(start, (i - 1).coerceAtLeast(start))
    }

    private fun unescapeJson(value: String): String {
        val sb = StringBuilder(value.length)
        var i = 0
        while (i < value.length) {
            val ch = value[i]
            if (ch == '\\' && i + 1 < value.length) {
                when (val next = value[i + 1]) {
                    '\\' -> sb.append('\\')
                    '"' -> sb.append('"')
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    't' -> sb.append('\t')
                    else -> sb.append(next)
                }
                i += 2
            } else {
                sb.append(ch)
                i++
            }
        }
        return sb.toString()
    }

    @Synchronized
    private fun ensureLoaded(explicitLibraryPath: String?) {
        if (isLoaded) return

        val candidatePath = explicitLibraryPath?.takeIf { it.isNotBlank() }
            ?: System.getProperty(LIBRARY_PATH_PROPERTY)?.takeIf { it.isNotBlank() }
            ?: System.getenv(LIBRARY_PATH_ENV)?.takeIf { it.isNotBlank() }

        if (candidatePath != null) {
            val file = File(candidatePath).absoluteFile
            require(file.isFile) {
                "Native Core library not found at: ${file.absolutePath}"
            }
            System.load(file.absolutePath)
            loadedLibraryPath = file.absolutePath
        } else {
            System.loadLibrary(LIBRARY_NAME)
            loadedLibraryPath = System.mapLibraryName(LIBRARY_NAME)
        }
        isLoaded = true
    }
}
