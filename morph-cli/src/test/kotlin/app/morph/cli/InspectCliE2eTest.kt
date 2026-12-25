package app.morph.cli

import app.morph.patcher.fixtures.patchClassesDex
import app.morph.patcher.bundle.PatchBundleInspector
import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.apksig.ApkSigner
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class InspectCliE2eTest {
    private data class CliOutput(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    )

    private val manifestJson = """
        {
          "schemaVersion": 1,
          "bundleId": "app.morph.e2e.bundle",
          "bundleName": "Morph E2E Privacy Pack",
          "version": "1.2.0",
          "minPatcherEngineVersion": "0.1.0",
          "targetPackages": [
            {
              "packageName": "com.example.chat",
              "allowedVersions": ["3.0.0"],
              "sourceCertificatePins": [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
              ]
            }
          ],
          "capabilities": {
            "allowedPermissions": [],
            "allowedExportedComponents": [],
            "allowedNativeLibraries": [],
            "allowedNetworkHosts": [],
            "maxAddedClasses": 4
          },
          "patches": [
            {
              "id": "disable-telemetry",
              "name": "Disable Telemetry",
              "description": "Removes telemetry reporters.",
              "targetPackages": ["com.example.chat"]
            }
          ],
          "runtimeExtensions": ["extensions/no-telemetry.mre"]
        }
    """.trimIndent()

    private fun runCli(
        xdgConfigHome: Path,
        xdgDataHome: Path,
        vararg args: String,
    ): CliOutput {
        val installDistDir = requireNotNull(System.getProperty("morph.cli.installDistDir"))
        val nativeLibPath = requireNotNull(System.getProperty("morph.native.library.path"))
        val workspaceRoot = requireNotNull(System.getProperty("morph.workspace.root"))

        val executable = File(installDistDir, "bin/morph-cli")
        assertTrue(executable.isFile && executable.canExecute())

        val pb = ProcessBuilder(listOf(executable.absolutePath) + args)
            .directory(File(workspaceRoot))
        pb.environment()["JAVA_OPTS"] =
            "-Dmorph.native.library.path=$nativeLibPath -Dmorph.workspace.root=$workspaceRoot"
        pb.environment()["XDG_CONFIG_HOME"] = xdgConfigHome.toAbsolutePath().toString()
        pb.environment()["XDG_DATA_HOME"] = xdgDataHome.toAbsolutePath().toString()

        val process = pb.start()
        val stdout = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
        val stderr = process.errorStream.readBytes().toString(StandardCharsets.UTF_8)
        val exitCode = process.waitFor()
        return CliOutput(exitCode, stdout, stderr)
    }

    private val payload = mapOf(
        "com/example/patches/NoTelemetry.class" to byteArrayOf(1),
        "classes.dex" to patchClassesDex(listOf("com.example.patches.NoTelemetry")),
        "patches.idx" to "com.example.patches.NoTelemetry\n".toByteArray(),
    )

    private fun writeZip(path: Path, entries: Map<String, ByteArray>, level: Int = Deflater.DEFAULT_COMPRESSION) {
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            zos.setLevel(level)
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    @Test
    fun `morph-cli inspect enforces Ed25519 signature, unsigned dev warning on stderr, and zip-slip or zip-bomb gates`(
        @TempDir tempDir: Path
    ) {
        val xdgConfig = tempDir.resolve("config")
        val xdgData = tempDir.resolve("data")

        // Generate trusted Ed25519 key via CLI
        val keygen = runCli(xdgConfig, xdgData, "keyring", "keygen", "release-key", "--json")
        assertEquals(0, keygen.exitCode, keygen.stderr)

        val privKeyPath = xdgConfig.resolve("morph/keyring/keys/release-key.ed25519.key")
        val secretSeed = TrustedKeyringStore.fromHex(Files.readString(privKeyPath, StandardCharsets.UTF_8).trim())

        // 1. Valid signed .mrp bundle
        val signedBundle = tempDir.resolve("privacy.mrp")
        writeZip(
            signedBundle,
            payload + mapOf(
                "manifest.json" to manifestJson.toByteArray(StandardCharsets.UTF_8),
                "extensions/no-telemetry.mre" to "dex-stub".toByteArray(StandardCharsets.UTF_8),
            ),
        )
        PatchBundleInspector.signBundle(signedBundle, secretSeed)

        val signedRes = runCli(xdgConfig, xdgData, "inspect", signedBundle.toString(), "--json")
        assertEquals(0, signedRes.exitCode, "stderr: ${signedRes.stderr}")
        assertTrue(signedRes.stdout.contains("\"kind\":\"patch-bundle\""), signedRes.stdout)
        assertTrue(signedRes.stdout.contains("\"signatureStatus\":\"VERIFIED\""), signedRes.stdout)
        assertTrue(signedRes.stdout.contains("\"signerKeyId\":\"release-key\""), signedRes.stdout)
        assertTrue(signedRes.stdout.contains("\"id\":\"disable-telemetry\""), signedRes.stdout)
        assertTrue(signedRes.stderr.isBlank(), "Expected clean stderr for verified bundle, got: ${signedRes.stderr}")

        // 2. 1-byte tampered .mrp bundle -> hard reject
        val tamperedBundle = tempDir.resolve("tampered.mrp")
        val tamperedBytes = Files.readAllBytes(signedBundle)
        tamperedBytes[30] = (tamperedBytes[30].toInt() xor 0x01).toByte()
        Files.write(tamperedBundle, tamperedBytes)

        val tamperedRes = runCli(xdgConfig, xdgData, "inspect", tamperedBundle.toString())
        assertNotEquals(0, tamperedRes.exitCode, "Tampered bundle must fail")
        assertTrue(tamperedRes.stderr.contains("signature", ignoreCase = true), tamperedRes.stderr)

        // 3. Unsigned .mrp bundle -> rejected by default, allowed with --allow-unsigned-bundle + loud stderr warning
        val unsignedBundle = tempDir.resolve("unsigned.mrp")
        writeZip(
            unsignedBundle,
            payload + mapOf(
                "manifest.json" to manifestJson.toByteArray(StandardCharsets.UTF_8),
                "extensions/no-telemetry.mre" to "dex-stub".toByteArray(StandardCharsets.UTF_8),
            ),
        )

        val unsignedDefault = runCli(xdgConfig, xdgData, "inspect", unsignedBundle.toString())
        assertNotEquals(0, unsignedDefault.exitCode, "Unsigned bundle must be rejected by default")
        assertTrue(unsignedDefault.stderr.contains("unsigned", ignoreCase = true), unsignedDefault.stderr)

        val unsignedDev = runCli(
            xdgConfig,
            xdgData,
            "inspect",
            unsignedBundle.toString(),
            "--allow-unsigned-bundle",
            "--json",
        )
        assertEquals(0, unsignedDev.exitCode, "stderr: ${unsignedDev.stderr}")
        assertTrue(unsignedDev.stdout.contains("\"signatureStatus\":\"UNSIGNED_DEV_OVERRIDE\""), unsignedDev.stdout)
        assertTrue(
            unsignedDev.stderr.contains("WARNING") && unsignedDev.stderr.contains("--allow-unsigned-bundle"),
            "Expected loud warning on stderr, got: ${unsignedDev.stderr}"
        )

        // 4. Zip-slip & zip-bomb bundles -> rejected even with --allow-unsigned-bundle
        val zipSlipBundle = tempDir.resolve("zipslip.mrp")
        writeZip(
            zipSlipBundle,
            payload + mapOf(
                "manifest.json" to manifestJson.toByteArray(StandardCharsets.UTF_8),
                "../escape.dex" to "evil".toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val zipSlipRes = runCli(xdgConfig, xdgData, "inspect", zipSlipBundle.toString(), "--allow-unsigned-bundle")
        assertNotEquals(0, zipSlipRes.exitCode, "Zip-slip bundle must be rejected")
        assertTrue(zipSlipRes.stderr.contains("traversal", ignoreCase = true), zipSlipRes.stderr)

        val zipBombBundle = tempDir.resolve("zipbomb.mrp")
        writeZip(
            zipBombBundle,
            payload + mapOf(
                "manifest.json" to manifestJson.toByteArray(StandardCharsets.UTF_8),
                "bomb.bin" to ByteArray(2 * 1024 * 1024),
            ),
            level = Deflater.BEST_COMPRESSION,
        )
        val zipBombRes = runCli(xdgConfig, xdgData, "inspect", zipBombBundle.toString(), "--allow-unsigned-bundle")
        assertNotEquals(0, zipBombRes.exitCode, "Zip-bomb bundle must be rejected")
        assertTrue(zipBombRes.stderr.contains("zip-bomb", ignoreCase = true), zipBombRes.stderr)
    }

    @Test
    fun `morph-cli inspect reports Target APK metadata, enforces Source Certificate Pin, and matches REA witness`(
        @TempDir tempDir: Path
    ) {
        val xdgConfig = tempDir.resolve("config")
        val xdgData = tempDir.resolve("data")

        val random = SecureRandom()
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, random) }.generateKeyPair()
        val now = Instant.now()
        val dn = X500Name("CN=E2E App Publisher, O=Example Corp")
        val certBuilder = JcaX509v3CertificateBuilder(
            dn,
            BigInteger(128, random).abs().max(BigInteger.ONE),
            Date.from(now.minus(1, ChronoUnit.DAYS)),
            Date.from(now.plus(365, ChronoUnit.DAYS)),
            dn,
            kp.public,
        )
        val cert = JcaX509CertificateConverter().getCertificate(
            certBuilder.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))
        )
        val expectedSha256 = TrustedKeyringStore.sha256Hex(cert.encoded)

        val unsignedApk = tempDir.resolve("app-unsigned.apk")
        val signedApk = tempDir.resolve("app-signed.apk")
        writeZip(
            unsignedApk,
            mapOf(
                "AndroidManifest.xml" to buildMinimalBinaryManifest("com.example.chat", "3.0.0", 300),
                "lib/arm64-v8a/libchat.so" to byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()),
            ),
        )

        val signerConfig = ApkSigner.SignerConfig.Builder("e2e-signer", kp.private, listOf(cert)).build()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedApk.toFile())
            .setOutputApk(signedApk.toFile())
            .setMinSdkVersion(26)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()

        // 1. Inspect with matching Source Certificate Pin
        val okRes = runCli(xdgConfig, xdgData, "inspect", signedApk.toString(), "--pin", expectedSha256, "--json")
        assertEquals(0, okRes.exitCode, "stderr: ${okRes.stderr}")
        assertTrue(okRes.stdout.contains("\"kind\":\"target-apk\""), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"packageName\":\"com.example.chat\""), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"versionName\":\"3.0.0\""), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"versionCode\":300"), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"arm64-v8a\""), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"sha256Hex\":\"$expectedSha256\""), okRes.stdout)
        assertTrue(okRes.stdout.contains("\"pinMatched\":true"), okRes.stdout)

        // 2. Inspect with mismatched Source Certificate Pin -> hard reject
        val wrongPin = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        val badRes = runCli(xdgConfig, xdgData, "inspect", signedApk.toString(), "--pin", wrongPin)
        assertNotEquals(0, badRes.exitCode, "Mismatched Source Certificate Pin must fail")
        assertTrue(badRes.stderr.contains("mismatch", ignoreCase = true), badRes.stderr)

        // 3. Cross-check with independent REA binary witness if present
        val reaBin = File("/home/nganu/.local/bin/rea")
        if (reaBin.isFile && reaBin.canExecute()) {
            val proc = ProcessBuilder(
                reaBin.absolutePath,
                "inspect-apk-signature",
                signedApk.toAbsolutePath().toString(),
                "--json",
            ).redirectErrorStream(true).start()
            val reaJson = proc.inputStream.readBytes().toString(StandardCharsets.UTF_8)
            assertEquals(0, proc.waitFor(), "REA failed:\n$reaJson")
            assertTrue(reaJson.lowercase().contains(expectedSha256), "REA output missing $expectedSha256:\n$reaJson")
        }
    }

    private fun buildMinimalBinaryManifest(packageName: String, versionName: String, versionCode: Int): ByteArray {
        val androidNs = "http://schemas.android.com/apk/res/android"
        val strings = listOf(
            "versionCode",
            "versionName",
            androidNs,
            "manifest",
            "package",
            packageName,
            versionName,
        )
        val stringData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = stringData.size()
            val s = strings[i]
            stringData.write(ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort(s.length.toShort()).array())
            stringData.write(s.toByteArray(StandardCharsets.UTF_16LE))
            stringData.write(byteArrayOf(0, 0))
        }
        while (stringData.size() % 4 != 0) stringData.write(0)
        val strBytes = stringData.toByteArray()

        val spStringsStart = 28 + strings.size * 4
        val spSize = spStringsStart + strBytes.size
        val spChunk = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001)
            putShort(28)
            putInt(spSize)
            putInt(strings.size)
            putInt(0)
            putInt(0)
            putInt(spStringsStart)
            putInt(0)
            for (o in offsets) putInt(o)
            put(strBytes)
        }.array()

        val resMapChunk = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0180)
            putShort(8)
            putInt(16)
            putInt(0x0101021b)
            putInt(0x0101021c)
        }.array()

        val attrs = listOf(
            intArrayOf(-1, 4, 5, 0x03, 5),
            intArrayOf(2, 0, -1, 0x10, versionCode),
            intArrayOf(2, 1, 6, 0x03, 6),
        )
        val elemSize = 16 + 20 + attrs.size * 20
        val elemChunk = ByteBuffer.allocate(elemSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0102)
            putShort(16)
            putInt(elemSize)
            putInt(1)
            putInt(-1)
            putInt(-1)
            putInt(3)
            putShort(20)
            putShort(20)
            putShort(attrs.size.toShort())
            putShort(0)
            putShort(0)
            putShort(0)
            for (a in attrs) {
                putInt(a[0])
                putInt(a[1])
                putInt(a[2])
                putShort(8)
                put(0)
                put(a[3].toByte())
                putInt(a[4])
            }
        }.array()

        val total = 8 + spChunk.size + resMapChunk.size + elemChunk.size
        return ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0003)
            putShort(8)
            putInt(total)
            put(spChunk)
            put(resMapChunk)
            put(elemChunk)
        }.array()
    }
}
