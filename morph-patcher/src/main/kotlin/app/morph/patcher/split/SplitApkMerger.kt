package app.morph.patcher.split

import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.apksig.ApkVerifier
import com.reandroid.apk.ApkBundle
import java.io.BufferedOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.UUID
import java.util.zip.ZipFile

open class SplitBundleException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

class SplitBundleSecurityException(message: String) : SplitBundleException(message)

class SplitCertificateMismatchException(message: String) : SplitBundleException(message)

data class SplitMergeResult(
    val sourceBundlePath: Path,
    val mergedApkPath: Path,
    val mergedSplitCount: Int,
    val splitNames: List<String>,
    val sourceCertificateSha256: Set<String>,
    val mergedApkSizeBytes: Long,
)

class SplitApkMerger(
    private val maxTotalUncompressedBytes: Long = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    private val maxEntryCount: Int = DEFAULT_MAX_ENTRY_COUNT,
) {
    companion object {
        const val DEFAULT_MAX_UNCOMPRESSED_BYTES: Long = 2L * 1024 * 1024 * 1024 // 2 GiB
        const val DEFAULT_MAX_ENTRY_COUNT: Int = 512
        val SUPPORTED_EXTENSIONS: Set<String> = setOf("apks", "apkm", "xapk")

        fun isSplitBundlePath(path: Path): Boolean {
            val fileName = path.fileName?.toString()?.lowercase() ?: return false
            val dot = fileName.lastIndexOf('.')
            if (dot < 0 || dot == fileName.lastIndex) return false
            return fileName.substring(dot + 1) in SUPPORTED_EXTENSIONS
        }
    }

    /**
     * Extracts and validates a Split APK Bundle (`.apks`, `.apkm`, `.xapk`), verifies that all
     * member split APKs carry an identical valid signing certificate set, and merges them into
     * a single standalone Target APK via ARSCLib.
     *
     * [beforeMerge] receives the extracted members and their shared certificate set, so callers can
     * reject the source before ARSCLib parses it.
     */
    fun merge(
        splitBundlePath: Path,
        outputApkPath: Path,
        minSdkVersion: Int = 24,
        beforeMerge: (members: List<Path>, certificateSha256: Set<String>) -> Unit = { _, _ -> },
    ): SplitMergeResult {
        val normalizedInput = splitBundlePath.toAbsolutePath().normalize()
        require(Files.isRegularFile(normalizedInput)) {
            "Split APK Bundle not found: $normalizedInput"
        }
        require(isSplitBundlePath(normalizedInput)) {
            "Unsupported Split APK Bundle extension for '${normalizedInput.fileName}'. Supported: ${SUPPORTED_EXTENSIONS.joinToString(", ")}"
        }

        val normalizedOut = outputApkPath.toAbsolutePath().normalize()
        normalizedOut.parent?.let { Files.createDirectories(it) }

        val workDir = Files.createTempDirectory("morph-split-merge-")
        val apkExtractDir = workDir.resolve("apks")
        Files.createDirectories(apkExtractDir)

        try {
            val extractedApks = extractSplitApksSafely(normalizedInput, apkExtractDir)
            if (extractedApks.isEmpty()) {
                throw SplitBundleException("Split APK Bundle contains no .apk entries: $normalizedInput")
            }

            val consistentCertSet = verifyConsistentCertificates(extractedApks, minSdkVersion)
            beforeMerge(extractedApks, consistentCertSet)

            val tmpOut = normalizedOut.parent.resolve(".morph-merged-${UUID.randomUUID()}.tmp")
            try {
                ApkBundle().use { bundle ->
                    bundle.loadApkDirectory(apkExtractDir.toFile(), false)
                    val mergedModule = bundle.mergeModules(false)
                    mergedModule.use { module ->
                        module.writeApk(tmpOut.toFile())
                    }
                }
                Files.move(
                    tmpOut,
                    normalizedOut,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (e: Exception) {
                Files.deleteIfExists(tmpOut)
                throw SplitBundleException("Failed to merge Split APK Bundle via ARSCLib: ${e.message}", e)
            }

            return SplitMergeResult(
                sourceBundlePath = normalizedInput,
                mergedApkPath = normalizedOut,
                mergedSplitCount = extractedApks.size,
                splitNames = extractedApks.map { it.fileName.toString() }.sorted(),
                sourceCertificateSha256 = consistentCertSet,
                mergedApkSizeBytes = Files.size(normalizedOut),
            )
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun extractSplitApksSafely(bundlePath: Path, targetDir: Path): List<Path> {
        val extracted = mutableListOf<Path>()
        val usedFileNames = mutableSetOf<String>()
        var totalBytesWritten = 0L
        var entryCount = 0
        val buf = ByteArray(64 * 1024)

        ZipFile(bundlePath.toFile()).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                entryCount++
                if (entryCount > maxEntryCount) {
                    throw SplitBundleSecurityException(
                        "Split APK Bundle exceeds maximum entry count ($maxEntryCount)"
                    )
                }

                validateSafeZipEntryName(entry.name)
                if (entry.isDirectory) continue

                if (entry.size > 0 && totalBytesWritten + entry.size > maxTotalUncompressedBytes) {
                    throw SplitBundleSecurityException(
                        "Split APK Bundle declared uncompressed size exceeds limit ($maxTotalUncompressedBytes bytes)"
                    )
                }

                if (!entry.name.lowercase().endsWith(".apk")) {
                    // Still enforce size cap on non-APK entries (e.g. manifest.json / obb) against zip-bombs
                    zip.getInputStream(entry).use { input ->
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            totalBytesWritten += n
                            if (totalBytesWritten > maxTotalUncompressedBytes) {
                                throw SplitBundleSecurityException(
                                    "Split APK Bundle uncompressed size exceeds limit ($maxTotalUncompressedBytes bytes)"
                                )
                            }
                        }
                    }
                    continue
                }

                val baseName = Path.of(entry.name).fileName.toString()
                val uniqueName = if (usedFileNames.add(baseName)) {
                    baseName
                } else {
                    val stem = baseName.removeSuffix(".apk")
                    var idx = 1
                    var candidate = "${stem}_$idx.apk"
                    while (!usedFileNames.add(candidate)) {
                        idx++
                        candidate = "${stem}_$idx.apk"
                    }
                    candidate
                }

                val dest = targetDir.resolve(uniqueName).normalize()
                if (!dest.startsWith(targetDir)) {
                    throw SplitBundleSecurityException("Zip-slip path traversal detected: ${entry.name}")
                }

                zip.getInputStream(entry).use { input ->
                    BufferedOutputStream(Files.newOutputStream(dest)).use { out ->
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            totalBytesWritten += n
                            if (totalBytesWritten > maxTotalUncompressedBytes) {
                                throw SplitBundleSecurityException(
                                    "Split APK Bundle uncompressed size exceeds limit ($maxTotalUncompressedBytes bytes)"
                                )
                            }
                            out.write(buf, 0, n)
                        }
                    }
                }
                extracted.add(dest)
            }
        }

        return extracted
    }

    private fun verifyConsistentCertificates(apkFiles: List<Path>, minSdkVersion: Int): Set<String> {
        var referenceCerts: Set<String>? = null
        var referenceApkName: String? = null

        for (apk in apkFiles.sortedBy { it.fileName.toString() }) {
            val result = try {
                ApkVerifier.Builder(apk.toFile())
                    .setMinCheckedPlatformVersion(minSdkVersion)
                    .build()
                    .verify()
            } catch (e: Exception) {
                throw SplitCertificateMismatchException(
                    "Split member '${apk.fileName}' failed signature verification: ${e.message}"
                )
            }

            if (!result.isVerified || result.signerCertificates.isEmpty()) {
                val reasons = result.allErrors.joinToString("; ") { it.toString() }
                throw SplitCertificateMismatchException(
                    "Split member '${apk.fileName}' is unsigned or has an invalid signature: $reasons"
                )
            }

            val certHashes = result.signerCertificates
                .map { TrustedKeyringStore.sha256Hex(it.encoded) }
                .toSet()

            if (referenceCerts == null) {
                referenceCerts = certHashes
                referenceApkName = apk.fileName.toString()
            } else if (referenceCerts != certHashes) {
                throw SplitCertificateMismatchException(
                    "Split certificate mismatch: '${apk.fileName}' ($certHashes) does not match '$referenceApkName' ($referenceCerts)"
                )
            }
        }

        return referenceCerts ?: emptySet()
    }

    private fun validateSafeZipEntryName(name: String) {
        if (name.isBlank() || name.startsWith("/") || name.startsWith("\\") || name.contains('\u0000') || name.contains('\\')) {
            throw SplitBundleSecurityException("Unsafe entry path in Split APK Bundle: $name")
        }
        if (name.split('/').any { it == ".." }) {
            throw SplitBundleSecurityException("Zip-slip entry rejected in Split APK Bundle: $name")
        }
    }
}
