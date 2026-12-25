package app.morph.patcher.bundle

import app.morph.patcher.keyring.TrustedKeyringStore
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PatchBundleInspectorTest {
    private val sampleManifestJson = """
        {
          "schemaVersion": 1,
          "bundleId": "app.morph.privacy.bundle",
          "bundleName": "Morph Privacy Core",
          "version": "1.0.0",
          "targetPackages": [
            {
              "packageName": "com.example.target",
              "allowedVersions": ["1.0.0", "1.1.0"],
              "sourceCertificatePins": [
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
              ]
            }
          ],
          "capabilities": {
            "allowedPermissions": [],
            "allowedExportedComponents": [],
            "allowedNativeLibraries": [],
            "allowedNetworkHosts": [],
            "maxAddedClasses": 8
          },
          "patches": [
            {
              "id": "strip-trackers",
              "name": "Strip Telemetry Trackers",
              "description": "Disables analytics SDK initialization hooks.",
              "targetPackages": ["com.example.target"]
            }
          ],
          "runtimeExtensions": ["extensions/privacy-guard.mre"]
        }
    """.trimIndent()

    private fun writeZip(path: Path, entries: Map<String, ByteArray>, compressionLevel: Int = Deflater.DEFAULT_COMPRESSION) {
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            zos.setLevel(compressionLevel)
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    @Test
    fun `inspects signed Patch Bundle against Trusted Keyring and rejects 1-byte tamper`(@TempDir tempDir: Path) {
        val keyring = TrustedKeyringStore(configDir = tempDir.resolve("config"))
        val generated = keyring.keygen("local-maintainer")
        val secretSeed = TrustedKeyringStore.fromHex(
            Files.readString(generated.privateKeyPath, StandardCharsets.UTF_8).trim()
        )

        val bundlePath = tempDir.resolve("privacy-core.mrp")
        writeZip(
            bundlePath,
            mapOf(
                "manifest.json" to sampleManifestJson.toByteArray(StandardCharsets.UTF_8),
                "extensions/privacy-guard.mre" to "fake-dex-placeholder".toByteArray(StandardCharsets.UTF_8),
            ),
        )

        val digestHex = PatchBundleInspector.signBundle(bundlePath, secretSeed)
        assertEquals(64, digestHex.length)

        val report = PatchBundleInspector.inspect(bundlePath, keyring.list(), allowUnsignedDev = false)
        assertEquals(BundleSignatureStatus.VERIFIED, report.signatureStatus)
        assertEquals("local-maintainer", report.signerKeyId)
        assertEquals(generated.entry.publicKeyHex, report.signerPublicKeyHex)
        assertEquals(generated.entry.fingerprintSha256, report.signerFingerprintSha256)
        assertEquals(digestHex, report.archiveDigestSha256)
        assertEquals("app.morph.privacy.bundle", report.manifest.bundleId)
        assertEquals(1, report.manifest.patches.size)
        assertEquals("strip-trackers", report.manifest.patches[0].id)
        assertEquals(listOf("extensions/privacy-guard.mre"), report.manifest.runtimeExtensions)

        // Flip 1 byte in archive -> must hard fail
        val tamperedPath = tempDir.resolve("tampered.mrp")
        val bytes = Files.readAllBytes(bundlePath)
        bytes[40] = (bytes[40].toInt() xor 0x01).toByte()
        Files.write(tamperedPath, bytes)

        val ex = assertThrows<SecurityException> {
            PatchBundleInspector.inspect(tamperedPath, keyring.list(), allowUnsignedDev = false)
        }
        assertTrue(ex.message.orEmpty().contains("signature", ignoreCase = true), ex.message)
    }

    @Test
    fun `rejects unsigned Patch Bundle by default and permits only with allowUnsignedDev`(@TempDir tempDir: Path) {
        val bundlePath = tempDir.resolve("unsigned.mrp")
        writeZip(
            bundlePath,
            mapOf(
                "manifest.json" to sampleManifestJson.toByteArray(StandardCharsets.UTF_8),
                "extensions/privacy-guard.mre" to "fake-dex".toByteArray(StandardCharsets.UTF_8),
            ),
        )

        val rejected = assertThrows<SecurityException> {
            PatchBundleInspector.inspect(bundlePath, trustedKeys = emptyList(), allowUnsignedDev = false)
        }
        assertTrue(rejected.message.orEmpty().contains("unsigned", ignoreCase = true), rejected.message)

        val devReport = PatchBundleInspector.inspect(bundlePath, trustedKeys = emptyList(), allowUnsignedDev = true)
        assertEquals(BundleSignatureStatus.UNSIGNED_DEV_OVERRIDE, devReport.signatureStatus)
        assertNull(devReport.signerKeyId)
        assertNull(devReport.signerPublicKeyHex)
        assertNotNull(devReport.manifest)
    }

    @Test
    fun `rejects zip-slip traversal and zip-bomb bundles in Native Core before JVM reads archive`(@TempDir tempDir: Path) {
        val zipSlipPath = tempDir.resolve("zipslip.mrp")
        writeZip(
            zipSlipPath,
            mapOf(
                "manifest.json" to sampleManifestJson.toByteArray(StandardCharsets.UTF_8),
                "../evil.dex" to "malicious".toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val slipEx = assertThrows<SecurityException> {
            PatchBundleInspector.inspect(zipSlipPath, trustedKeys = emptyList(), allowUnsignedDev = true)
        }
        assertTrue(slipEx.message.orEmpty().contains("traversal", ignoreCase = true), slipEx.message)

        // Create a real high-ratio DEFLATE zip-bomb (2 MiB of zeroes compresses to ~2 KiB -> ~1000x ratio)
        val zipBombPath = tempDir.resolve("zipbomb.mrp")
        val zeros = ByteArray(2 * 1024 * 1024)
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.setLevel(Deflater.BEST_COMPRESSION)
            zos.putNextEntry(ZipEntry("manifest.json"))
            zos.write(sampleManifestJson.toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("bomb.bin"))
            zos.write(zeros)
            zos.closeEntry()
        }
        Files.write(zipBombPath, baos.toByteArray())

        val bombEx = assertThrows<SecurityException> {
            PatchBundleInspector.inspect(zipBombPath, trustedKeys = emptyList(), allowUnsignedDev = true)
        }
        assertTrue(bombEx.message.orEmpty().contains("zip-bomb", ignoreCase = true), bombEx.message)
    }
}
