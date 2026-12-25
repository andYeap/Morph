package app.morph.patcher.apk

import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.apksig.ApkSigner
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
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
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TargetApkInspectorTest {
    private data class SigningIdentity(
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
        val sha256Hex: String,
    )

    private fun generateSigningIdentity(cn: String): SigningIdentity {
        val random = SecureRandom()
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, random) }.generateKeyPair()
        val now = Instant.now()
        val dn = X500Name("CN=$cn, O=Morph Test Fixture")
        val builder = JcaX509v3CertificateBuilder(
            dn,
            BigInteger(128, random).abs().max(BigInteger.ONE),
            Date.from(now.minus(1, ChronoUnit.DAYS)),
            Date.from(now.plus(365, ChronoUnit.DAYS)),
            dn,
            kp.public,
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
        return SigningIdentity(
            privateKey = kp.private,
            certificate = cert,
            sha256Hex = TrustedKeyringStore.sha256Hex(cert.encoded),
        )
    }

    /**
     * Builds a minimal valid Android binary XML (AXML) `AndroidManifest.xml` containing
     * `<manifest package="..." android:versionCode="..." android:versionName="..."><uses-sdk android:minSdkVersion="..." android:targetSdkVersion="..."/></manifest>`.
     */
    private fun buildBinaryManifest(
        packageName: String,
        versionName: String,
        versionCode: Int,
        minSdk: Int,
        targetSdk: Int,
    ): ByteArray {
        val androidNs = "http://schemas.android.com/apk/res/android"
        // Indices 0..3 match resourceMap entries
        val strings = listOf(
            "versionCode",      // 0 -> 0x0101021b
            "versionName",      // 1 -> 0x0101021c
            "minSdkVersion",    // 2 -> 0x0101020c
            "targetSdkVersion", // 3 -> 0x01010270
            androidNs,          // 4
            "manifest",         // 5
            "package",          // 6
            packageName,        // 7
            versionName,        // 8
            "uses-sdk",         // 9
        )

        // 1. String pool chunk (UTF-16LE)
        val stringData = ByteArrayOutputStream()
        val stringOffsets = IntArray(strings.size)
        for (i in strings.indices) {
            stringOffsets[i] = stringData.size()
            val s = strings[i]
            val lenBuf = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort(s.length.toShort()).array()
            stringData.write(lenBuf)
            stringData.write(s.toByteArray(StandardCharsets.UTF_16LE))
            stringData.write(byteArrayOf(0, 0))
        }
        while (stringData.size() % 4 != 0) stringData.write(0)
        val stringDataBytes = stringData.toByteArray()

        val spHeaderSize = 28
        val spOffsetsSize = strings.size * 4
        val spStringsStart = spHeaderSize + spOffsetsSize
        val spChunkSize = spStringsStart + stringDataBytes.size
        val spChunk = ByteBuffer.allocate(spChunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001) // RES_STRING_POOL_TYPE
            putShort(spHeaderSize.toShort())
            putInt(spChunkSize)
            putInt(strings.size)
            putInt(0) // styleCount
            putInt(0) // flags (UTF-16)
            putInt(spStringsStart)
            putInt(0) // stylesStart
            for (off in stringOffsets) putInt(off)
            put(stringDataBytes)
        }.array()

        // 2. Resource map chunk
        val resIds = intArrayOf(0x0101021b, 0x0101021c, 0x0101020c, 0x01010270)
        val resMapSize = 8 + resIds.size * 4
        val resMapChunk = ByteBuffer.allocate(resMapSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0180) // RES_XML_RESOURCE_MAP_TYPE
            putShort(8)
            putInt(resMapSize)
            for (id in resIds) putInt(id)
        }.array()

        fun startElementChunk(nameIdx: Int, attrs: List<IntArray>): ByteArray {
            val size = 16 + 20 + attrs.size * 20
            return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0x0102) // RES_XML_START_ELEMENT_TYPE
                putShort(16)
                putInt(size)
                putInt(1) // lineNumber
                putInt(-1) // comment
                putInt(-1) // ns
                putInt(nameIdx)
                putShort(20) // attributeStart
                putShort(20) // attributeSize
                putShort(attrs.size.toShort())
                putShort(0) // idIndex
                putShort(0) // classIndex
                putShort(0) // styleIndex
                for (a in attrs) {
                    putInt(a[0]) // ns
                    putInt(a[1]) // name
                    putInt(a[2]) // rawValue
                    putShort(8)  // typedValue.size
                    put(0)       // typedValue.res0
                    put(a[3].toByte()) // typedValue.dataType
                    putInt(a[4]) // typedValue.data
                }
            }.array()
        }

        // <manifest package="..." android:versionCode="..." android:versionName="...">
        val manifestStart = startElementChunk(
            nameIdx = 5,
            attrs = listOf(
                intArrayOf(-1, 6, 7, 0x03, 7),               // package = string[7]
                intArrayOf(4, 0, -1, 0x10, versionCode),     // versionCode = int
                intArrayOf(4, 1, 8, 0x03, 8),                // versionName = string[8]
            ),
        )
        // <uses-sdk android:minSdkVersion="..." android:targetSdkVersion="..."/>
        val usesSdkStart = startElementChunk(
            nameIdx = 9,
            attrs = listOf(
                intArrayOf(4, 2, -1, 0x10, minSdk),
                intArrayOf(4, 3, -1, 0x10, targetSdk),
            ),
        )

        val totalSize = 8 + spChunk.size + resMapChunk.size + manifestStart.size + usesSdkStart.size
        return ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0003) // RES_XML_TYPE
            putShort(8)
            putInt(totalSize)
            put(spChunk)
            put(resMapChunk)
            put(manifestStart)
            put(usesSdkStart)
        }.array()
    }

    private fun buildUnsignedApk(path: Path, packageName: String, versionName: String, versionCode: Int) {
        val manifest = buildBinaryManifest(packageName, versionName, versionCode, minSdk = 26, targetSdk = 35)
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(manifest)
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so"))
            zos.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("lib/x86_64/libdemo.so"))
            zos.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
            zos.closeEntry()
        }
    }

    private fun signApk(inputApk: Path, outputApk: Path, identity: SigningIdentity) {
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "fixture-signer",
            identity.privateKey,
            listOf(identity.certificate),
        ).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk.toFile())
            .setOutputApk(outputApk.toFile())
            .setMinSdkVersion(26)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }

    @Test
    fun `inspects signed Target APK, validates Source Certificate Pin, rejects mismatched or unsigned APK, and matches REA witness`(
        @TempDir tempDir: Path
    ) {
        val genuineSigner = generateSigningIdentity("Genuine Developer")
        val imposterSigner = generateSigningIdentity("Imposter Mirror")

        val unsignedApk = tempDir.resolve("unsigned.apk")
        val genuineApk = tempDir.resolve("genuine-signed.apk")
        val imposterApk = tempDir.resolve("imposter-signed.apk")

        buildUnsignedApk(unsignedApk, "com.example.demo", "2.4.1", 42)
        signApk(unsignedApk, genuineApk, genuineSigner)
        signApk(unsignedApk, imposterApk, imposterSigner)

        // 1. Inspect genuine APK
        val report = TargetApkInspector.inspect(genuineApk)
        assertEquals("com.example.demo", report.manifest.packageName)
        assertEquals("2.4.1", report.manifest.versionName)
        assertEquals(42L, report.manifest.versionCode)
        assertEquals(26, report.manifest.minSdkVersion)
        assertEquals(35, report.manifest.targetSdkVersion)
        assertEquals(listOf("arm64-v8a", "x86_64"), report.abis)
        assertTrue(report.signatureVerified, "Genuine signed APK must verify")
        assertTrue(report.signatureSchemes.containsAll(listOf("v1", "v2", "v3")), "Schemes: ${report.signatureSchemes}")
        assertEquals(1, report.signerCertificates.size)
        assertEquals(genuineSigner.sha256Hex, report.signerCertificates[0].sha256Hex)

        // 2. Source Certificate Pin matching succeeds (case-insensitive & colon-tolerant)
        val colonPin = genuineSigner.sha256Hex.uppercase().chunked(2).joinToString(":")
        val matched = TargetApkInspector.verifySourceCertificatePin(report, listOf(colonPin))
        assertEquals(genuineSigner.sha256Hex, matched)

        // 3. Mismatched Source Certificate Pin on imposter APK fails hard
        val imposterReport = TargetApkInspector.inspect(imposterApk)
        assertTrue(imposterReport.signatureVerified)
        assertThrows<SourceCertificatePinMismatchException> {
            TargetApkInspector.verifySourceCertificatePin(imposterReport, listOf(genuineSigner.sha256Hex))
        }

        // 4. Unsigned APK fails Source Certificate Pin
        val unsignedReport = TargetApkInspector.inspect(unsignedApk)
        assertFalse(unsignedReport.signatureVerified)
        assertThrows<SourceCertificatePinMismatchException> {
            TargetApkInspector.verifySourceCertificatePin(unsignedReport, listOf(genuineSigner.sha256Hex))
        }

        // 5. Cross-check certificate SHA-256 with independent REA binary witness if installed
        val reaBin = File("/home/nganu/.local/bin/rea")
        if (reaBin.isFile && reaBin.canExecute()) {
            val process = ProcessBuilder(
                reaBin.absolutePath,
                "inspect-apk-signature",
                genuineApk.toAbsolutePath().toString(),
                "--json",
            ).redirectErrorStream(true).start()
            val reaOutput = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
            val exitCode = process.waitFor()
            assertEquals(0, exitCode, "REA inspect-apk-signature failed:\n$reaOutput")
            assertTrue(
                reaOutput.lowercase().contains(genuineSigner.sha256Hex),
                "REA inspect-apk-signature output did not contain expected SHA-256 ${genuineSigner.sha256Hex}:\n$reaOutput"
            )
        }
    }
}
