package app.morph.patcher.doctor

import app.morph.nativecore.NativeCore
import app.morph.nativecore.NativeCoreInfo
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

enum class CheckStatus {
    PASS,
    WARN,
    FAIL,
}

data class DoctorCheck(
    val id: String,
    val label: String,
    val status: CheckStatus,
    val summary: String,
    val details: Map<String, String> = emptyMap(),
)

data class DoctorReport(
    val checks: List<DoctorCheck>,
) {
    val isHealthy: Boolean
        get() = checks.none { it.status == CheckStatus.FAIL }
}

data class DoctorEnvironment(
    val osArch: String,
    val javaVersion: String,
    val javaFeatureVersion: Int,
    val userHome: Path,
    val env: Map<String, String>,
    val workspaceRoot: Path?,
    val nativeProbe: () -> Result<NativeCoreInfo>,
) {
    companion object {
        fun system(
            workspaceRoot: Path? = discoverWorkspaceRoot(),
            nativeProbe: () -> Result<NativeCoreInfo> = { runCatching { NativeCore.probe() } },
        ): DoctorEnvironment {
            return DoctorEnvironment(
                osArch = System.getProperty("os.arch") ?: "unknown",
                javaVersion = System.getProperty("java.version") ?: "unknown",
                javaFeatureVersion = Runtime.version().feature(),
                userHome = Path.of(System.getProperty("user.home") ?: "."),
                env = System.getenv(),
                workspaceRoot = workspaceRoot,
                nativeProbe = nativeProbe,
            )
        }

        fun discoverWorkspaceRoot(startDir: Path = Path.of("").toAbsolutePath()): Path? {
            val fromProp = System.getProperty("morph.workspace.root")?.takeIf { it.isNotBlank() }
            if (fromProp != null) {
                val p = Path.of(fromProp).toAbsolutePath().normalize()
                if (p.toFile().isDirectory) return p
            }
            var current: Path? = startDir.toAbsolutePath().normalize()
            while (current != null) {
                if (File(current.toFile(), "settings.gradle.kts").isFile &&
                    File(current.toFile(), "morph-native/Cargo.toml").isFile
                ) {
                    return current
                }
                current = current.parent
            }
            return null
        }
    }
}

class DoctorService {
    companion object {
        private const val MIN_JVM_FEATURE_VERSION = 21
        private val SUPPORTED_64BIT_ARCHS = setOf("amd64", "x86_64", "aarch64", "arm64", "arm64-v8a")
    }

    fun runDiagnostics(environment: DoctorEnvironment = DoctorEnvironment.system()): DoctorReport {
        val nativeResult = environment.nativeProbe()
        val checks = listOf(
            checkNativeCore(nativeResult),
            checkAbi64Bit(environment.osArch, nativeResult.getOrNull()),
            checkJvm(environment.javaVersion, environment.javaFeatureVersion),
            checkAdb(environment.env),
            checkXdgDirectories(environment.userHome, environment.env),
            checkDependencyLocks(environment.workspaceRoot),
        )
        return DoctorReport(checks)
    }

    private fun checkNativeCore(nativeResult: Result<NativeCoreInfo>): DoctorCheck {
        return nativeResult.fold(
            onSuccess = { info ->
                if (info.is64Bit) {
                    DoctorCheck(
                        id = "native-core",
                        label = "Native Core",
                        status = CheckStatus.PASS,
                        summary = "Loaded v${info.version} (${info.abi})",
                        details = buildMap {
                            put("version", info.version)
                            put("abi", info.abi)
                            info.libraryPath?.let { put("libraryPath", it) }
                        },
                    )
                } else {
                    DoctorCheck(
                        id = "native-core",
                        label = "Native Core",
                        status = CheckStatus.FAIL,
                        summary = "Loaded v${info.version} with unsupported non-64-bit ABI (${info.abi})",
                        details = mapOf("version" to info.version, "abi" to info.abi),
                    )
                }
            },
            onFailure = { error ->
                DoctorCheck(
                    id = "native-core",
                    label = "Native Core",
                    status = CheckStatus.FAIL,
                    summary = "Failed to load Native Core: ${error.message ?: error::class.simpleName}",
                )
            },
        )
    }

    private fun checkAbi64Bit(osArch: String, nativeInfo: NativeCoreInfo?): DoctorCheck {
        val normalizedHost = osArch.lowercase()
        val hostIs64Bit = normalizedHost in SUPPORTED_64BIT_ARCHS
        val nativeIs64Bit = nativeInfo?.is64Bit ?: false

        return when {
            hostIs64Bit && nativeInfo != null && nativeIs64Bit -> DoctorCheck(
                id = "abi-64bit",
                label = "64-bit ABI",
                status = CheckStatus.PASS,
                summary = "Host $osArch / Native ${nativeInfo.abi}",
                details = mapOf("hostArch" to osArch, "nativeAbi" to nativeInfo.abi),
            )
            hostIs64Bit && nativeInfo == null -> DoctorCheck(
                id = "abi-64bit",
                label = "64-bit ABI",
                status = CheckStatus.WARN,
                summary = "Host $osArch is 64-bit, but Native Core ABI could not be verified",
                details = mapOf("hostArch" to osArch),
            )
            else -> DoctorCheck(
                id = "abi-64bit",
                label = "64-bit ABI",
                status = CheckStatus.FAIL,
                summary = "Unsupported 32-bit or non-64-bit architecture (host=$osArch, native=${nativeInfo?.abi ?: "unavailable"})",
                details = mapOf("hostArch" to osArch),
            )
        }
    }

    private fun checkJvm(javaVersion: String, javaFeatureVersion: Int): DoctorCheck {
        return if (javaFeatureVersion >= MIN_JVM_FEATURE_VERSION) {
            DoctorCheck(
                id = "jvm",
                label = "JVM",
                status = CheckStatus.PASS,
                summary = "Java $javaVersion (feature $javaFeatureVersion >= $MIN_JVM_FEATURE_VERSION)",
                details = mapOf("version" to javaVersion, "feature" to javaFeatureVersion.toString()),
            )
        } else {
            DoctorCheck(
                id = "jvm",
                label = "JVM",
                status = CheckStatus.FAIL,
                summary = "Java $javaVersion is below minimum required JVM $MIN_JVM_FEATURE_VERSION",
                details = mapOf("version" to javaVersion, "feature" to javaFeatureVersion.toString()),
            )
        }
    }

    private fun checkAdb(env: Map<String, String>): DoctorCheck {
        val adbFile = locateAdb(env)
        return if (adbFile != null) {
            DoctorCheck(
                id = "adb",
                label = "ADB (optional)",
                status = CheckStatus.PASS,
                summary = "Found at ${adbFile.absolutePath}",
                details = mapOf("path" to adbFile.absolutePath),
            )
        } else {
            DoctorCheck(
                id = "adb",
                label = "ADB (optional)",
                status = CheckStatus.WARN,
                summary = "adb not found on PATH (optional for offline patching)",
            )
        }
    }

    private fun locateAdb(env: Map<String, String>): File? {
        val executableNames = listOf("adb", "adb.exe")
        val pathEntries = env["PATH"]
            ?.split(File.pathSeparatorChar)
            ?.filter { it.isNotBlank() }
            .orEmpty()

        for (dir in pathEntries) {
            for (name in executableNames) {
                val candidate = File(dir, name)
                if (candidate.isFile && candidate.canExecute()) {
                    return candidate.absoluteFile
                }
            }
        }

        val sdkRoots = listOfNotNull(env["ANDROID_HOME"], env["ANDROID_SDK_ROOT"])
        for (sdkRoot in sdkRoots) {
            for (name in executableNames) {
                val candidate = File(sdkRoot, "platform-tools/$name")
                if (candidate.isFile && candidate.canExecute()) {
                    return candidate.absoluteFile
                }
            }
        }
        return null
    }

    private fun checkXdgDirectories(userHome: Path, env: Map<String, String>): DoctorCheck {
        val configDir = resolveXdgBase(env["XDG_CONFIG_HOME"], userHome.resolve(".config")).resolve("morph")
        val dataDir = resolveXdgBase(env["XDG_DATA_HOME"], userHome.resolve(".local/share")).resolve("morph")
        val cacheDir = resolveXdgBase(env["XDG_CACHE_HOME"], userHome.resolve(".cache")).resolve("morph")

        val dirs = mapOf(
            "config" to configDir,
            "data" to dataDir,
            "cache" to cacheDir,
        )

        val unwritable = dirs.filterValues { !isDirectoryReadyOrCreatable(it) }
        return if (unwritable.isEmpty()) {
            DoctorCheck(
                id = "xdg-dirs",
                label = "XDG Directories",
                status = CheckStatus.PASS,
                summary = "Ready (config=$configDir, data=$dataDir, cache=$cacheDir)",
                details = dirs.mapValues { it.value.toString() },
            )
        } else {
            DoctorCheck(
                id = "xdg-dirs",
                label = "XDG Directories",
                status = CheckStatus.FAIL,
                summary = "Unwritable XDG paths: ${unwritable.keys.joinToString(", ")}",
                details = dirs.mapValues { it.value.toString() },
            )
        }
    }

    private fun resolveXdgBase(envValue: String?, fallback: Path): Path {
        return envValue
            ?.takeIf { it.isNotBlank() }
            ?.let { Path.of(it) }
            ?: fallback
    }

    private fun isDirectoryReadyOrCreatable(target: Path): Boolean {
        if (Files.exists(target)) {
            return Files.isDirectory(target) && Files.isWritable(target)
        }
        var parent: Path? = target.toAbsolutePath().normalize().parent
        while (parent != null && !Files.exists(parent)) {
            parent = parent.parent
        }
        return parent != null && Files.isDirectory(parent) && Files.isWritable(parent)
    }

    private fun checkDependencyLocks(workspaceRoot: Path?): DoctorCheck {
        if (workspaceRoot == null) {
            return DoctorCheck(
                id = "dependency-locks",
                label = "Dependency Checksum Locks",
                status = CheckStatus.WARN,
                summary = "Workspace root not detected; skipped source lockfile verification",
            )
        }

        val gradleVerification = workspaceRoot.resolve("gradle/verification-metadata.xml")
        val cargoLock = workspaceRoot.resolve("morph-native/Cargo.lock")

        val gradleHasSha256 = Files.isRegularFile(gradleVerification) &&
            Files.readString(gradleVerification).contains("<sha256")
        val cargoHasChecksums = Files.isRegularFile(cargoLock) &&
            Files.readString(cargoLock).contains("checksum =")

        val details = mapOf(
            "gradleVerification" to if (gradleHasSha256) "locked-sha256" else "missing-or-unlocked",
            "cargoLock" to if (cargoHasChecksums) "locked-sha256" else "missing-or-unlocked",
        )

        return if (gradleHasSha256 && cargoHasChecksums) {
            DoctorCheck(
                id = "dependency-locks",
                label = "Dependency Checksum Locks",
                status = CheckStatus.PASS,
                summary = "Gradle SHA-256 verification metadata and Cargo.lock checksums present",
                details = details,
            )
        } else {
            val missing = buildList {
                if (!gradleHasSha256) add("gradle/verification-metadata.xml")
                if (!cargoHasChecksums) add("morph-native/Cargo.lock")
            }
            DoctorCheck(
                id = "dependency-locks",
                label = "Dependency Checksum Locks",
                status = CheckStatus.FAIL,
                summary = "Missing or incomplete SHA-256 lockfiles: ${missing.joinToString(", ")}",
                details = details,
            )
        }
    }
}
