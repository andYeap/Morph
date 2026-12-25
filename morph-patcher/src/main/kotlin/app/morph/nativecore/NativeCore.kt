package app.morph.nativecore

import java.io.File
import java.nio.file.Path

data class NativeCoreInfo(
    val version: String,
    val abi: String,
    val is64Bit: Boolean,
    val libraryPath: String?,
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
    external fun nativeSignPatchBundle(path: String, secretSeed: ByteArray): String

    @JvmStatic
    external fun nativeVerifyPatchBundle(
        path: String,
        trustedPublicKeysConcat: ByteArray,
        allowUnsignedDev: Boolean,
    ): String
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
