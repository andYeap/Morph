package app.morph.patcher.pipeline

import app.morph.patcher.fixtures.rewriteApk
import app.morph.patcher.audit.SecurityAuditReport
import app.morph.nativecore.NativeCore
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keystore.KeyAlgorithm
import app.morph.patcher.signing.ApkSigningService
import app.morph.patcher.signing.SecurityAuditMetadata
import app.morph.patcher.split.SplitApkMerger
import app.morph.patcher.split.SplitBundleSecurityException
import app.morph.patcher.split.SplitCertificateMismatchException
import app.morph.patcher.verify.PatchedApkVerifier
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import com.reandroid.apk.ApkModule
import com.reandroid.archive.ByteInputSource
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.BufferedOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SplitAlignSignVerifyTest {
    private data class DevSigner(
        val keyPair: KeyPair,
        val certificate: X509Certificate,
        val certSha256: String,
    )

    private fun createDevSigner(cn: String): DevSigner {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val kp = kpg.generateKeyPair()
        val now = Date()
        val expiry = Date(now.time + 365L * 86_400_000L)
        val x500 = X500Name("CN=$cn, O=Synthetic Test Publisher")
        val cert = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                x500,
                BigInteger(64, SecureRandom()).abs().max(BigInteger.ONE),
                now,
                expiry,
                x500,
                kp.public,
            ).build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))
        )
        return DevSigner(kp, cert, TrustedKeyringStore.sha256Hex(cert.encoded))
    }

    private fun buildMinimalBinaryApk(
        outputApk: Path,
        packageName: String,
        splitName: String? = null,
        extraEntries: Map<String, ByteArray> = emptyMap(),
        signer: DevSigner? = null,
    ) {
        val rawApk = if (signer != null) outputApk.parent.resolve("${outputApk.fileName}.unsigned.apk") else outputApk
        val manifest = AndroidManifestBlock.empty().apply {
            setPackageName(packageName)
            versionCode = 1
            versionName = "1.0.0"
            if (splitName != null) {
                setSplit(splitName, true)
            }
            refresh()
        }

        val module = ApkModule()
        module.setManifest(manifest)
        if (splitName == null) {
            val table = TableBlock.createEmpty()
            table.getOrCreatePackage(0x7f, packageName)
            table.refresh()
            module.setTableBlock(table)
            module.add(ByteInputSource(MINIMAL_DEX_BYTES, "classes.dex"))
        }
        for ((entryName, bytes) in extraEntries) {
            val src = ByteInputSource(bytes, entryName)
            src.method = ZipEntry.DEFLATED // deliberately DEFLATED to prove Native Core converts .so to STORED 16 KiB
            module.add(src)
        }
        module.writeApk(rawApk.toFile())
        module.close()

        if (signer != null) {
            val signerConfig = ApkSigner.SignerConfig.Builder(
                "dev-signer",
                KeyConfig.Jca(signer.keyPair.private),
                listOf(signer.certificate),
            ).build()
            ApkSigner.Builder(listOf(signerConfig))
                .setInputApk(rawApk.toFile())
                .setOutputApk(outputApk.toFile())
                .setMinSdkVersion(24)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .build()
                .sign()
            Files.deleteIfExists(rawApk)
        }
    }

    private fun packageZipBundle(outputBundle: Path, files: Map<String, Path>, extraRawEntries: Map<String, ByteArray> = emptyMap()) {
        ZipOutputStream(BufferedOutputStream(Files.newOutputStream(outputBundle))).use { zos ->
            for ((entryName, filePath) in files) {
                zos.putNextEntry(ZipEntry(entryName))
                Files.copy(filePath, zos)
                zos.closeEntry()
            }
            for ((entryName, bytes) in extraRawEntries) {
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    private fun runReaInspectApkSignature(apkPath: Path): String {
        val reaBin = File("/home/nganu/.local/bin/rea")
        assertTrue(reaBin.isFile && reaBin.canExecute(), "REA CLI must be installed at ${reaBin.absolutePath}")
        val pb = ProcessBuilder(
            reaBin.absolutePath,
            "inspect-apk-signature",
            apkPath.toAbsolutePath().toString(),
            "--json",
        ).redirectErrorStream(true)
        val process = pb.start()
        val output = process.inputStream.readBytes().toString(StandardCharsets.UTF_8)
        val exitCode = process.waitFor()
        assertEquals(0, exitCode, "rea inspect-apk-signature failed (exit=$exitCode):\n$output")
        return output
    }

    private fun assertReaSignatureWitness(apkPath: Path, expectedCertSha256: String) {
        val reaJson = runReaInspectApkSignature(apkPath)
        assertTrue(
            reaJson.contains("\"sha256_fingerprint\":\"$expectedCertSha256\"", ignoreCase = true),
            "REA must observe exact vault cert SHA-256 ($expectedCertSha256):\n$reaJson"
        )
        assertTrue(reaJson.contains("\"v2\":{\"present\":true"), "REA must report v2 present:\n$reaJson")
        assertTrue(reaJson.contains("\"v3\":{\"present\":true"), "REA must report v3 present:\n$reaJson")
        assertTrue(reaJson.contains("\"matches_apk\":true"), "REA must confirm digest matches_apk:\n$reaJson")
        assertTrue(reaJson.contains("\"schemes_agree_on_signer\":true"), "REA must confirm schemes agree on signer:\n$reaJson")
        assertTrue(reaJson.contains("\"strongest_scheme\":\"v3\""), "REA must report strongest_scheme v3:\n$reaJson")
        assertTrue(reaJson.contains("\"self_consistent\":true"), "REA must confirm self_consistent:\n$reaJson")
        assertFalse(reaJson.contains("\"matches_apk\":false"), "REA reported a digest mismatch:\n$reaJson")
        assertFalse(reaJson.contains("\"self_consistent\":false"), "REA reported inconsistent posture:\n$reaJson")
    }

    private fun computeArchiveMemberInventory(apkPath: Path): Map<String, String> {
        val inventory = linkedMapOf<String, String>()
        ZipFile(apkPath.toFile()).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                inventory[entry.name] = TrustedKeyringStore.sha256Hex(bytes)
            }
        }
        return inventory
    }

    @Test
    fun `single Target APK is repacked to 16 KiB so alignment, signed v2 and v3 via DeviceKeystoreVault, and witnessed by REA`(
        @TempDir tempDir: Path
    ) {
        val vault = DeviceKeystoreVault(dataDir = tempDir.resolve("data"))
        val passphrase = "test-vault-passphrase".toCharArray()
        val vaultInfo = vault.init(passphrase = passphrase, algorithm = KeyAlgorithm.EC)
        val keyMaterial = vault.loadKeyMaterial(passphrase = passphrase)

        val targetApk = tempDir.resolve("target-single.apk")
        buildMinimalBinaryApk(
            outputApk = targetApk,
            packageName = "com.example.single",
            extraEntries = mapOf(
                "lib/arm64-v8a/libdummy.so" to DUMMY_ELF64_SO,
            ),
        )

        // Confirm input APK fails 16 KiB alignment before repackaging
        val preAlign = NativeCore.verifyApkAlignment(targetApk)
        assertFalse(preAlign.aligned, "Raw input APK with DEFLATED .so must fail 16 KiB alignment check")

        val patchedApk = tempDir.resolve("out/patched-single.apk")
        val sidecarAudit = tempDir.resolve("out/patched-single.audit.json")
        val signResult = ApkSigningService().alignAndSignApk(
            inputApk = targetApk,
            outputApk = patchedApk,
            keyMaterial = keyMaterial,
            auditMetadata = SecurityAuditMetadata(targetPackage = "com.example.single", report = SecurityAuditReport()),
            auditSidecarOutput = sidecarAudit,
        )

        assertEquals(vaultInfo.certificateSha256, signResult.signerCertificateSha256)
        assertEquals(1, signResult.repackSummary.soAlignedCount)
        assertTrue(signResult.embeddedAuditReport)
        assertTrue(Files.isRegularFile(sidecarAudit))

        val verifier = PatchedApkVerifier(vault)
        val report = verifier.verify(patchedApk)
        assertTrue(report.valid, "Patched APK verification failed: ${report.errors}")
        assertTrue(report.signature.v2Verified)
        assertTrue(report.signature.v3Verified)
        assertEquals(listOf(vaultInfo.certificateSha256), report.signature.signerCertificatesSha256)
        assertTrue(report.alignment.aligned)
        assertEquals(1, report.alignment.soEntries.size)
        assertEquals(0L, report.alignment.soEntries[0].dataOffset % 16_384L)
        assertTrue(report.auditReport.valid)
        assertEquals("embedded", report.auditReport.source)

        // Sidecar audit report verification also passes
        val sidecarReport = verifier.verify(patchedApk, auditReportPath = sidecarAudit)
        assertTrue(sidecarReport.valid, "Sidecar verification failed: ${sidecarReport.errors}")
        assertEquals("sidecar", sidecarReport.auditReport.source)

        // Independent binary witness via REA inspect-apk-signature + member hash inventory
        assertReaSignatureWitness(patchedApk, vaultInfo.certificateSha256)
        val inventory = computeArchiveMemberInventory(patchedApk)
        assertEquals(
            TrustedKeyringStore.sha256Hex(DUMMY_ELF64_SO),
            inventory["lib/arm64-v8a/libdummy.so"],
            "Patched APK .so member SHA-256 must match original uncompressed payload"
        )
        assertTrue(inventory.containsKey(SecurityAuditMetadata.EMBEDDED_ENTRY_NAME))
    }

    @Test
    fun `Split APK Bundles in apks, apkm, and xapk formats merge via ARSCLib, align 16 KiB, sign v2 and v3, and pass REA witness`(
        @TempDir tempDir: Path
    ) {
        val devSigner = createDevSigner("Split Developer")
        val baseApk = tempDir.resolve("splits/base.apk")
        val abiSplitApk = tempDir.resolve("splits/split_config.arm64_v8a.apk")
        Files.createDirectories(baseApk.parent)

        buildMinimalBinaryApk(
            outputApk = baseApk,
            packageName = "com.example.splitapp",
            splitName = null,
            signer = devSigner,
        )
        buildMinimalBinaryApk(
            outputApk = abiSplitApk,
            packageName = "com.example.splitapp",
            splitName = "config.arm64_v8a",
            extraEntries = mapOf("lib/arm64-v8a/libsplitnative.so" to DUMMY_ELF64_SO),
            signer = devSigner,
        )

        val vault = DeviceKeystoreVault(dataDir = tempDir.resolve("vault-data"))
        val pass = "split-vault-pass".toCharArray()
        val vaultInfo = vault.init(passphrase = pass, algorithm = KeyAlgorithm.RSA)
        val keyMaterial = vault.loadKeyMaterial(passphrase = pass)

        val merger = SplitApkMerger()
        val signingService = ApkSigningService()
        val verifier = PatchedApkVerifier(vault)

        for (ext in listOf("apks", "apkm", "xapk")) {
            val bundlePath = tempDir.resolve("bundle.$ext")
            val entries = if (ext == "xapk") {
                mapOf(
                    "com.example.splitapp.apk" to baseApk,
                    "config.arm64_v8a.apk" to abiSplitApk,
                )
            } else {
                mapOf(
                    "base.apk" to baseApk,
                    "split_config.arm64_v8a.apk" to abiSplitApk,
                )
            }
            val meta = if (ext == "xapk") {
                mapOf("manifest.json" to """{"package_name":"com.example.splitapp"}""".toByteArray())
            } else {
                emptyMap()
            }
            packageZipBundle(bundlePath, entries, meta)

            val mergedApk = tempDir.resolve("merged-$ext.apk")
            val mergeResult = merger.merge(bundlePath, mergedApk)
            assertEquals(2, mergeResult.mergedSplitCount)
            assertEquals(setOf(devSigner.certSha256), mergeResult.sourceCertificateSha256)

            // Confirm merged APK actually contains the .so from the ABI split and classes.dex from base
            ZipFile(mergedApk.toFile()).use { zip ->
                assertTrue(zip.getEntry("AndroidManifest.xml") != null, "Merged $ext missing AndroidManifest.xml")
                assertTrue(zip.getEntry("classes.dex") != null, "Merged $ext missing classes.dex")
                assertTrue(zip.getEntry("lib/arm64-v8a/libsplitnative.so") != null, "Merged $ext missing split .so")
            }

            val patchedApk = tempDir.resolve("patched-$ext.apk")
            signingService.alignAndSignApk(
                inputApk = mergedApk,
                outputApk = patchedApk,
                keyMaterial = keyMaterial,
                auditMetadata = SecurityAuditMetadata(targetPackage = "com.example.splitapp", report = SecurityAuditReport()),
            )

            val verifyReport = verifier.verify(patchedApk)
            assertTrue(verifyReport.valid, "Verification failed for $ext: ${verifyReport.errors}")
            assertTrue(verifyReport.signature.v2Verified)
            assertTrue(verifyReport.signature.v3Verified)
            assertTrue(verifyReport.alignment.aligned)
            assertEquals(1, verifyReport.alignment.soEntries.size)
            assertEquals("lib/arm64-v8a/libsplitnative.so", verifyReport.alignment.soEntries[0].name)
            assertEquals(0L, verifyReport.alignment.soEntries[0].dataOffset % 16_384L)

            if (ext == "apks") {
                assertReaSignatureWitness(patchedApk, vaultInfo.certificateSha256)
                val inventory = computeArchiveMemberInventory(patchedApk)
                assertEquals(
                    TrustedKeyringStore.sha256Hex(DUMMY_ELF64_SO),
                    inventory["lib/arm64-v8a/libsplitnative.so"],
                    "Merged+patched APK .so member SHA-256 must match split payload"
                )
                assertTrue(inventory.containsKey("AndroidManifest.xml"))
                assertTrue(inventory.containsKey("classes.dex"))
                assertTrue(inventory.containsKey(SecurityAuditMetadata.EMBEDDED_ENTRY_NAME))
            }
        }
    }

    @Test
    fun `SplitApkMerger rejects certificate mismatch, archive size limit exceeded, and zip-slip`(
        @TempDir tempDir: Path
    ) {
        val devA = createDevSigner("Legit Developer")
        val devB = createDevSigner("Malicious Spoofer")

        val baseApk = tempDir.resolve("base.apk")
        val evilSplit = tempDir.resolve("split_evil.apk")
        buildMinimalBinaryApk(baseApk, "com.example.mismatch", splitName = null, signer = devA)
        buildMinimalBinaryApk(evilSplit, "com.example.mismatch", splitName = "config.arm64_v8a", signer = devB)

        // 1. Certificate mismatch between splits
        val mismatchBundle = tempDir.resolve("mismatch.apks")
        packageZipBundle(mismatchBundle, mapOf("base.apk" to baseApk, "split_config.arm64_v8a.apk" to evilSplit))
        assertThrows<SplitCertificateMismatchException> {
            SplitApkMerger().merge(mismatchBundle, tempDir.resolve("out-mismatch.apk"))
        }

        // 2. Archive size limit exceeded
        val smallLimitMerger = SplitApkMerger(maxTotalUncompressedBytes = 1024L)
        assertThrows<SplitBundleSecurityException> {
            smallLimitMerger.merge(mismatchBundle, tempDir.resolve("out-oversize.apk"))
        }

        // 3. Zip-slip inside split bundle
        val zipSlipBundle = tempDir.resolve("zipslip.apks")
        packageZipBundle(zipSlipBundle, emptyMap(), mapOf("../escape.apk" to byteArrayOf(1, 2, 3)))
        assertThrows<SplitBundleSecurityException> {
            SplitApkMerger().merge(zipSlipBundle, tempDir.resolve("out-zipslip.apk"))
        }
    }

    @Test
    fun `PatchedApkVerifier rejects 1-byte tampered APK and mismatched sidecar audit report`(
        @TempDir tempDir: Path
    ) {
        val vault = DeviceKeystoreVault(dataDir = tempDir.resolve("data"))
        val pass = "tamper-test-pass".toCharArray()
        vault.init(passphrase = pass)
        val keyMaterial = vault.loadKeyMaterial(passphrase = pass)

        val targetApk = tempDir.resolve("target.apk")
        buildMinimalBinaryApk(
            targetApk,
            "com.example.tamper",
            extraEntries = mapOf("lib/arm64-v8a/libdummy.so" to DUMMY_ELF64_SO),
        )

        val patchedApk = tempDir.resolve("patched.apk")
        val sidecarAudit = tempDir.resolve("patched.audit.json")
        ApkSigningService().alignAndSignApk(
            inputApk = targetApk,
            outputApk = patchedApk,
            keyMaterial = keyMaterial,
            auditMetadata = SecurityAuditMetadata(targetPackage = "com.example.tamper", report = SecurityAuditReport()),
            auditSidecarOutput = sidecarAudit,
        )

        // Mismatched sidecar SHA-256 fails
        val badSidecar = tempDir.resolve("bad.audit.json")
        Files.writeString(
            badSidecar,
            SecurityAuditMetadata(
                targetPackage = "com.example.tamper",
                apkSha256 = "0".repeat(64),
                report = SecurityAuditReport(),
            ).toJson(),
        )
        val badAuditReport = PatchedApkVerifier(vault).verify(patchedApk, auditReportPath = badSidecar)
        assertFalse(badAuditReport.valid)
        assertFalse(badAuditReport.auditReport.valid)

        // 1-byte tamper in APK fails signature check
        val raw = Files.readAllBytes(patchedApk)
        raw[16_384] = (raw[16_384].toInt() xor 0xFF).toByte()
        Files.write(patchedApk, raw)

        val tamperedReport = PatchedApkVerifier(vault).verify(patchedApk)
        assertFalse(tamperedReport.valid)
        assertFalse(tamperedReport.signature.verified)
    }

    @Test
    fun `verification trusts only the local vault signer and a complete signed report`(@TempDir tempDir: Path) {
        fun vault(name: String) = DeviceKeystoreVault(dataDir = tempDir.resolve(name)).also {
            it.init(passphrase = "gate-pass".toCharArray(), algorithm = KeyAlgorithm.EC)
        }
        val mine = vault("mine")
        val key = mine.loadKeyMaterial(passphrase = "gate-pass".toCharArray())
        val target = tempDir.resolve("target.apk")
        buildMinimalBinaryApk(target, "com.example.gate")
        val genuine = SecurityAuditMetadata(
            targetPackage = "com.example.gate",
            signerCertificateSha256 = key.certificateSha256,
            report = SecurityAuditReport(),
        ).toJson()

        var counter = 0
        /** Ditandatangani [key], dengan [embedded] persis sebagai laporannya. */
        fun signed(embedded: String?): Path {
            val name = "case-${counter++}"
            val input = if (embedded == null) target else rewriteApk(
                target, tempDir.resolve("$name-in.apk"),
                mapOf(SecurityAuditMetadata.EMBEDDED_ENTRY_NAME to embedded.toByteArray()),
            )
            return tempDir.resolve("$name.apk").also { ApkSigningService().alignAndSignApk(input, it, key) }
        }
        val good = signed(genuine)
        val accepted = PatchedApkVerifier(mine).verify(good)
        assertTrue(accepted.valid, "${accepted.errors}")

        fun refused(expected: String, apk: Path, sidecar: String? = null, verifier: PatchedApkVerifier = PatchedApkVerifier(mine)) {
            val file = sidecar?.let { Files.writeString(tempDir.resolve("sidecar-${counter++}.json"), it) }
            val report = verifier.verify(apk, auditReportPath = file)
            assertFalse(report.valid, "accepted although: $expected")
            assertTrue(report.errors.any { expected in it }, "expected '$expected' in ${report.errors}")
        }
        refused("does not belong to this Device Keystore Vault", good, verifier = PatchedApkVerifier(vault("other")))
        refused("Device Keystore Vault", good, verifier = PatchedApkVerifier(DeviceKeystoreVault(tempDir.resolve("none"))))
        refused("'report'", signed(genuine.replace(Regex("\"report\":\\{.*\\},"), "")))
        refused("'signerCertificateSha256'", signed(genuine.replace(Regex("\"signerCertificateSha256\":\"[0-9a-f]+\","), "")))
        refused("does not match APK signer", signed(genuine.replace(key.certificateSha256, "0".repeat(64))))
        refused("targetPackage", signed(genuine.replace("com.example.gate", "com.example.other")))
        refused("addedClassCount", signed(genuine.replace("\"addedClassCount\":0", "\"addedClassCount\":7")))
        refused("Missing Security Audit metadata", signed(null))

        // Sidecar hanya tambahan: tidak menggantikan laporan bertanda tangan dan tidak boleh bertentangan.
        fun sidecar(apk: Path, json: String) =
            json.dropLast(1) + ",\"apkSha256\":\"${app.morph.patcher.io.Digests.sha256Hex(apk)}\"}"
        val bare = signed(null)
        refused("Missing Security Audit metadata", bare, sidecar(bare, genuine))
        refused(
            "differs from the report inside the APK", good,
            sidecar(good, genuine.replace("\"networkHosts\":[]", "\"networkHosts\":[\"evil.example\"]")),
        )
    }

    companion object {
        // Minimal valid-magic ELF64 header + padding payload for 16 KiB alignment tests
        private val DUMMY_ELF64_SO: ByteArray = ByteArray(128).also { buf ->
            buf[0] = 0x7f
            buf[1] = 'E'.code.toByte()
            buf[2] = 'L'.code.toByte()
            buf[3] = 'F'.code.toByte()
            buf[4] = 2 // ELFCLASS64
            buf[5] = 1 // ELFDATA2LSB
            buf[6] = 1 // EV_CURRENT
            buf[16] = 3 // ET_DYN
            buf[18] = 0xb7.toByte() // EM_AARCH64
        }

        // Minimal DEX header placeholder bytes
        private val MINIMAL_DEX_BYTES: ByteArray =
            "dex\n035\u0000".toByteArray(StandardCharsets.US_ASCII) + ByteArray(104)
    }
}
