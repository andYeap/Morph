package app.morph.nativecore

import java.io.File

data class NativeCoreInfo(
    val version: String,
    val abi: String,
    val is64Bit: Boolean,
    val libraryPath: String?,
)

object NativeCoreBridge {
    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeAbi(): String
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
