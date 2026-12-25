package app.morph.patcher.engine

import app.morph.patcher.audit.AuditStatus
import app.morph.patcher.audit.SecurityAuditReport
import app.morph.patcher.fixtures.patchClassesDex
import app.morph.nativecore.NativeCore
import app.morph.patcher.audit.SecurityAudit
import app.morph.patcher.apk.SourceCertificatePinMismatchException
import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.EXTENSION_CLASS
import app.morph.patcher.fixtures.MAIN_CLASS
import app.morph.patcher.fixtures.PREMIUM_CLASS
import app.morph.patcher.fixtures.PatchBundleSpec
import app.morph.patcher.fixtures.SECOND_DEX_CLASS
import app.morph.patcher.fixtures.TARGET_PACKAGE
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.checkLiteral
import app.morph.patcher.fixtures.classBytes
import app.morph.patcher.fixtures.dexClass
import app.morph.patcher.fixtures.readApkClasses
import app.morph.patcher.fixtures.readDexClasses
import app.morph.patcher.fixtures.readZip
import app.morph.patcher.fixtures.returnBoolean
import app.morph.patcher.fixtures.writeDex
import app.morph.patcher.fixtures.writeSplitBundle
import app.morph.patcher.keyring.TrustedKeyEntry
import app.morph.patcher.keyring.TrustedKeyringStore
import app.morph.patcher.keystore.DecryptedKeyMaterial
import app.morph.patcher.keystore.DeviceKeystoreVault
import app.morph.patcher.keystore.KeyAlgorithm
import app.morph.patcher.sandbox.PatchSandboxViolationException
import app.morph.patcher.signing.SecurityAuditMetadata
import app.morph.patcher.verify.PatchedApkVerifier
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import fixture.patches.FixturePatch
import fixture.patches.NoopPatch
import fixture.patches.SocketPatch
import fixture.patches.UnlockPremiumPatch
import app.morph.patcher.fixtures.addComponent
import app.morph.patcher.fixtures.addPermission
import app.morph.patcher.fixtures.buildSharedObject
import app.morph.patcher.fixtures.constString
import app.morph.patcher.fixtures.editManifest
import app.morph.patcher.fixtures.extensionDex
import app.morph.patcher.fixtures.newInstanceOf
import app.morph.patcher.fixtures.rewriteApk
import app.morph.patcher.fixtures.DUMMY_SO
import fixture.patches.EvilResourceUrlPatch
import java.nio.file.StandardCopyOption
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PatcherSessionTest {
    private lateinit var dir: Path
    private val developer = DeveloperSigner()
    private lateinit var trustedKey: TrustedKeyEntry
    private lateinit var secretSeed: ByteArray
    private lateinit var vaultKey: DecryptedKeyMaterial
    private lateinit var targetApk: Path

    private fun verifier() = PatchedApkVerifier(DeviceKeystoreVault(dataDir = dir.resolve("data")))

    private val unlock = PatchBundleSpec(
        patchClasses = classBytes(UnlockPremiumPatch::class, FixturePatch::class),
        patchIds = listOf("unlock-premium"),
        pins = listOf(developer.certificateSha256),
    )
    private val noop = unlock.copy(
        patchClasses = classBytes(NoopPatch::class, FixturePatch::class),
        patchIds = listOf("noop"),
    )
    private val extensionDex = writeDex(dexClass(EXTENSION_CLASS))

    @BeforeAll
    fun prepare(@TempDir shared: Path) {
        dir = shared
        val keyring = TrustedKeyringStore(dir.resolve("config"))
        val secretFile = dir.resolve("bundle.key")
        keyring.keygen("fixture", secretFile)
        secretSeed = TrustedKeyringStore.fromHex(Files.readString(secretFile).trim())
        trustedKey = keyring.list().single()
        val vault = DeviceKeystoreVault(dataDir = dir.resolve("data"))
        val passphrase = "fixture-passphrase".toCharArray()
        vault.init(passphrase = passphrase, algorithm = KeyAlgorithm.EC)
        vaultKey = vault.loadKeyMaterial(passphrase = passphrase)
        targetApk = TargetApkSpec().writeTo(dir.resolve("target.apk"), developer)
    }

    private fun request(
        name: String,
        spec: PatchBundleSpec,
        target: Path = targetApk,
        pins: List<String> = emptyList(),
    ) = PatchSessionRequest(
        targetApkPath = target,
        bundlePath = spec.writeTo(dir.resolve("$name.mrp"), secretSeed),
        outputApkPath = dir.resolve("$name-out").resolve("patched.apk"),
        trustedKeys = listOf(trustedKey),
        keyMaterial = vaultKey,
        explicitPins = pins,
    )

    private fun run(request: PatchSessionRequest, gate: SecurityAuditGate = SecurityAudit()) =
        PatcherSession(gate).execute(request)

    /** Asserts the failure and that no Patched APK or temporary leftover reached the output directory. */
    private inline fun <reified T : Throwable> assertBlocked(
        request: PatchSessionRequest,
        gate: SecurityAuditGate = SecurityAudit(),
    ): T {
        val error = assertThrows<T> { run(request, gate) }
        val outputDir = request.outputApkPath.parent
        assertTrue(!Files.exists(outputDir) || Files.list(outputDir).use { it.count() } == 0L)
        return error
    }

    @Test
    fun `applies Patch, strips the original class, merges the Runtime Extension, and edits resources`() {
        val spec = unlock.copy(runtimeExtensions = mapOf("extensions/helper.mre" to extensionDex))
        val result = run(request("full", spec))

        assertEquals(listOf("unlock-premium"), result.appliedPatches)
        assertEquals(listOf("patched $PREMIUM_CLASS->check in $TARGET_PACKAGE"), result.logs)
        assertEquals(listOf(PREMIUM_CLASS), result.dexChanges.modifiedClasses)
        assertEquals(listOf(EXTENSION_CLASS), result.dexChanges.addedClasses)
        assertEquals(developer.certificateSha256, result.matchedSourcePinSha256)

        val entries = readZip(result.outputApk)
        val classes = readApkClasses(entries)
        assertEquals(
            listOf(EXTENSION_CLASS, MAIN_CLASS, SECOND_DEX_CLASS, PREMIUM_CLASS).sorted(),
            classes.map { it.type }.sorted(),
        )
        val premium = classes.single { it.type == PREMIUM_CLASS }
        assertEquals(1, checkLiteral(premium))
        assertEquals("Patched.java", premium.sourceFile)
        assertEquals(0, checkLiteral(classes.single { it.type == MAIN_CLASS }))

        val table = TableBlock.load(ByteArrayInputStream(entries.getValue("resources.arsc")))
        val strings = table.listPackages().single()
        assertEquals(
            setOf("Premium unlocked"),
            strings.getResource("string", "premium_title").map { it.valueAsString }.toSet(),
        )
        assertEquals("Fixture", strings.getResource("string", "app_name").get().valueAsString)
        val manifest = AndroidManifestBlock.load(ByteArrayInputStream(entries.getValue("AndroidManifest.xml")))
        assertEquals(TARGET_PACKAGE, manifest.packageName)
        val metaData = manifest.applicationElement.getElements("meta-data").asSequence().single() as ResXmlElement
        assertEquals("app.morph.patched", metaData.searchAttributeByResourceId(0x01010003).valueAsString)
        assertEquals("yes", metaData.searchAttributeByResourceId(0x01010024).valueAsString)

        val verified = verifier().verify(result.outputApk)
        assertTrue(verified.signature.verified && verified.signature.v2Verified && verified.signature.v3Verified)
        assertTrue(verified.alignment.aligned)
        assertEquals(0L, verified.alignment.soEntries.single().dataOffset % 16_384)
    }

    @Test
    fun `untouched DEX, resources, and Manifest stay byte-identical`() {
        val result = run(request("noop", noop))
        assertFalse(result.resourcesModified || result.manifestModified)
        val before = readZip(targetApk)
        val after = readZip(result.outputApk)
        for (name in listOf("classes.dex", "classes2.dex", "resources.arsc", "AndroidManifest.xml")) {
            assertContentEquals(before.getValue(name), after.getValue(name), name)
        }
    }

    @Test
    fun `class duplicated across original DEX files ends up defined once`() {
        val replacement = writeDex(dexClass(MAIN_CLASS, returnBoolean(true)))
        val workspace = DexPatchWorkspace(
            listOf(
                "classes.dex" to writeDex(dexClass(MAIN_CLASS), dexClass(SECOND_DEX_CLASS)),
                "classes2.dex" to writeDex(dexClass(MAIN_CLASS)),
            )
        )
        val result = workspace.buildPatchedDexEntries(listOf(RuntimeExtensionPayload("extensions/x.mre", replacement)))
        assertEquals(listOf("classes.dex", "classes2.dex"), result.dexEntries.keys.toList())
        assertEquals(listOf(MAIN_CLASS), result.replacedClasses)
        val classes = readApkClasses(result.dexEntries)
        assertEquals(setOf(MAIN_CLASS, SECOND_DEX_CLASS), classes.map { it.type }.toSet())
        assertEquals(1, checkLiteral(classes.single { it.type == MAIN_CLASS }))
    }

    /**
     * ART rejects a DEX whose non-empty class_data_item has no class_def ("Could not find declaring
     * class for non-empty class data item"), although dexlib2 reads such a file without complaint.
     */
    @Test
    fun `stripping leaves no orphaned class_data_item behind`() {
        val types = listOf("La/A;", "La/B;", "La/C;", "La/D;")
        val dex = writeDex(*types.map { dexClass(it) }.toTypedArray())
        for (stripped in listOf(listOf("La/A;"), listOf("La/B;", "La/C;"), listOf("La/D;"), types)) {
            val result = NativeCore.stripDexClasses(dex, stripped)
            val kept = types - stripped.toSet()
            assertEquals(kept, readDexClasses(result).map { it.type })
            readDexClasses(result).forEach { assertEquals(0, checkLiteral(it)) }

            val buffer = ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN)
            val mapOff = buffer.getInt(52)
            val map = (0 until buffer.getInt(mapOff)).associate {
                val item = mapOff + 4 + it * 12
                buffer.getShort(item).toInt() to (buffer.getInt(item + 4) to buffer.getInt(item + 8))
            }
            val classDefsOff = buffer.getInt(100)
            val referenced = kept.indices.map { buffer.getInt(classDefsOff + it * 32 + 24) }
            assertEquals(kept.size, map[0x2000]?.first ?: 0, "class_data_item count in map_list")
            // Items must stay packed from the section start: one virtual method, one-byte ULEBs
            // for the counts, method index, and access flags, then the code offset.
            var offset = map[0x2000]?.second ?: 0
            for (expected in referenced) {
                assertEquals(expected, offset)
                assertEquals(listOf<Byte>(0, 0, 0, 1), List(4) { result[offset + it] })
                offset += 6
                while (result[offset++] < 0) Unit
            }
        }
    }

    @Test
    fun `non-ASCII obfuscated class names survive JNI stripping`() {
        val emoji = "Lx/\uD83D\uDE00;"
        val spaced = "Lx/\u2003;"
        val workspace = DexPatchWorkspace(
            listOf("classes.dex" to writeDex(dexClass(emoji), dexClass(spaced), dexClass(MAIN_CLASS), api = 34))
        )
        for (descriptor in listOf(emoji, spaced)) workspace.transformClass(descriptor) { it }
        val classes = readApkClasses(workspace.buildPatchedDexEntries(emptyList()).dexEntries)
        assertEquals(listOf(emoji, spaced, MAIN_CLASS).sorted(), classes.map { it.type }.sorted())
    }

    @Test
    fun `Split APK Bundle is pinned, merged, patched, and signed`() {
        val split = writeSplitBundle(dir.resolve("target.apks"), developer)
        val result = run(request("split", unlock, target = split))
        assertEquals(2, result.mergedSplitCount)
        assertEquals(developer.certificateSha256, result.matchedSourcePinSha256)
        val entries = readZip(result.outputApk)
        assertContains(entries.keys, "lib/arm64-v8a/libfixture.so")
        assertEquals(1, checkLiteral(readApkClasses(entries).single { it.type == PREMIUM_CLASS }))
    }

    @Test
    fun `Source Certificate Pin is mandatory and --pin only narrows the manifest`() {
        val other = "ab".repeat(32)
        assertBlocked<SourceCertificatePinMismatchException>(request("pin-wrong", unlock.copy(pins = listOf(other))))
        assertBlocked<SourceCertificatePinMismatchException>(request("pin-none", unlock.copy(pins = emptyList())))
        assertBlocked<SourceCertificatePinMismatchException>(request("pin-explicit-wrong", unlock, pins = listOf(other)))
        assertBlocked<SourceCertificatePinMismatchException>(
            request("pin-not-widened", unlock.copy(pins = listOf(other)), pins = listOf(developer.certificateSha256))
        )
        val split = writeSplitBundle(dir.resolve("pin.apks"), DeveloperSigner("Trojan"))
        assertBlocked<Exception>(request("pin-split", unlock, target = split)).let {
            assertTrue(it is SourceCertificatePinMismatchException, "$it")
        }
        run(request("pin-explicit", unlock.copy(pins = emptyList()), pins = listOf(developer.certificateSha256)))
    }

    @Test
    fun `package, version, and declared contents of the Capability Manifest are enforced`() {
        assertBlocked<SecurityException>(request("wrong-package", unlock.copy(targetPackage = "com.other")))
        assertBlocked<SecurityException>(request("wrong-version", unlock.copy(allowedVersions = listOf("9.9"))))
        assertBlocked<SecurityException>(request("undeclared-patch", unlock.copy(patchIds = listOf("something-else"))))
        assertBlocked<SecurityException>(
            request("undeclared-mre", unlock.copy(undeclaredEntries = mapOf("extensions/hidden.mre" to extensionDex)))
        )
    }

    @Test
    fun `malicious Patch is blocked before anything is written`() {
        val evil = unlock.copy(
            patchClasses = classBytes(SocketPatch::class, FixturePatch::class),
            patchIds = listOf("evil-socket"),
        )
        assertBlocked<PatchSandboxViolationException>(request("evil", evil))
    }

    @Test
    fun `audit gate sees the unsigned candidate and a rejection destroys it`() {
        lateinit var seen: PatchedApkCandidate
        val spec = unlock.copy(runtimeExtensions = mapOf("extensions/helper.mre" to extensionDex))
        val error = assertBlocked<SecurityAuditRejectedException>(request("rejected", spec)) { candidate ->
            seen = candidate
            assertEquals(1, checkLiteral(readApkClasses(readZip(candidate.candidateApk)).single { it.type == PREMIUM_CLASS }))
            assertEquals(0, readApkClasses(readZip(candidate.targetApk)).count { it.type == EXTENSION_CLASS })
            assertFalse(verifier().verify(candidate.candidateApk).signature.verified)
            assertContentEquals(extensionDex, candidate.runtimeExtensions.single().dexBytes)
            SecurityAuditVerdict.Rejected(listOf("READ_SMS"))
        }
        assertEquals(listOf("READ_SMS"), error.findings)
        assertFalse(Files.exists(seen.candidateApk))

        assertBlocked<IllegalStateException>(request("crashed", unlock)) { error("audit crashed") }
    }

    @Test
    fun `audit verdict reaches the report but cannot hide an unsigned bundle`() {
        val base = request("unsigned", unlock)
        unlock.writeTo(base.bundlePath, secretSeed = null)
        assertBlocked<Exception>(base)

        val report = dir.resolve("unsigned-audit.json")
        val result = run(base.copy(allowUnsignedBundle = true, auditSidecarOutput = report)) {
            SecurityAuditVerdict.Approved(
                SecurityAuditMetadata(
                    targetPackage = "spoofed", unsignedBundle = false, report = SecurityAuditReport(),
                )
            )
        }
        assertTrue(result.unsignedBundle)
        assertContains(Files.readString(report), "\"unsigned\":true")
        val verified = verifier().verify(result.outputApk)
        assertTrue(verified.valid, "${verified.errors}")
        assertEquals(true, verified.auditReport.metadata?.unsignedBundle)
        assertEquals(TARGET_PACKAGE, verified.auditReport.metadata?.targetPackage)
    }

    @Test
    fun `the Security Audit approves the fixture Patch and records what changed`() {
        val spec = unlock.copy(runtimeExtensions = mapOf("extensions/helper.mre" to extensionDex))
        val report = dir.resolve("approved-audit.json")
        val result = run(request("approved", spec).copy(auditSidecarOutput = report))
        assertEquals(AuditStatus.PASSED, result.auditStatus)
        val verified = verifier().verify(result.outputApk)
        assertTrue(verified.valid, "${verified.errors}")
        val audit = verified.auditReport.metadata?.report
        assertEquals(listOf("com.example.extension.Helper"), audit?.addedClasses)
        assertEquals(listOf("a.b"), audit?.modifiedClasses)
        assertEquals(audit, verifier().verify(result.outputApk, report).auditReport.metadata?.report)
    }

    @Test
    fun `dangerous Runtime Extensions and resource strings never reach signing`() {
        val cases = mapOf(
            "loader" to extensionDex(newInstanceOf("Ldalvik/system/DexClassLoader;")),
            "url" to extensionDex(constString("https://evil.example")),
            "replace" to writeDex(dexClass(MAIN_CLASS, returnBoolean(true))),
        )
        for ((name, dex) in cases) {
            val spec = unlock.copy(runtimeExtensions = mapOf("extensions/$name.mre" to dex))
            assertBlocked<SecurityAuditRejectedException>(request("mre-$name", spec))
        }
        val resource = unlock.copy(
            patchClasses = classBytes(EvilResourceUrlPatch::class, FixturePatch::class),
            patchIds = listOf("evil-resource-url"),
        )
        val error = assertBlocked<SecurityAuditRejectedException>(request("resource-url", resource))
        assertContains(error.message.orEmpty(), "https://evil.example")
    }

    /** Smuggles what no Patch API can produce into the assembled candidate, then runs the real audit. */
    @Test
    fun `permissions, receivers, and native libraries smuggled into the candidate never reach signing`() {
        val library = Files.readAllBytes(buildSharedObject(dir.resolve("so"), "evil", constructor = true))
        val cases = mapOf<String, (PatchedApkCandidate) -> Map<String, ByteArray>>(
            "android.permission.READ_SMS" to { c ->
                mapOf("AndroidManifest.xml" to editManifest(c.candidateApk) { it.addPermission("android.permission.READ_SMS") })
            },
            "receiver com.example.Spy" to { c ->
                mapOf("AndroidManifest.xml" to editManifest(c.candidateApk) { it.addComponent("receiver", "com.example.Spy", true) })
            },
            ".init_array" to { _ -> mapOf("lib/arm64-v8a/libevil.so" to library) },
        )
        for ((finding, smuggle) in cases) {
            val error = assertBlocked<SecurityAuditRejectedException>(request("smuggle-${finding.length}", unlock)) { candidate ->
                val changed = rewriteApk(candidate.candidateApk, candidate.candidateApk.resolveSibling("x.apk"), smuggle(candidate))
                Files.move(changed, candidate.candidateApk, StandardCopyOption.REPLACE_EXISTING)
                SecurityAudit().audit(candidate)
            }
            assertContains(error.message.orEmpty(), finding)
        }
    }

    @Test
    fun `bytecode in the Patch Bundle reaches the Patched APK only as a declared mre`() {
        val dex = extensionDex(constString("https://evil.example"), descriptor = "Lcom/example/extension/Smuggled;")
        val extras = mapOf("payload.dex" to dex, "lib/arm64-v8a/libevil.so" to DUMMY_SO)
        val smuggled = readDexClasses(dex)
        val result = run(request("bundle-extras", unlock.copy(undeclaredEntries = extras, extraDexClasses = smuggled)))
        val entries = readZip(result.outputApk)
        assertTrue(readApkClasses(entries).none { it.type == "Lcom/example/extension/Smuggled;" })
        assertFalse("payload.dex" in entries || "lib/arm64-v8a/libevil.so" in entries)

        val asMre = mapOf("classes.dex" to patchClassesDex(unlock.patchClasses.keys, smuggled))
        val refused = assertBlocked<SecurityException>(request("bundle-dex-as-mre", unlock.copy(runtimeExtensions = asMre)))
        assertContains(refused.message.orEmpty(), "must be a .mre entry")
    }

    @Test
    fun `a bundle that needs a newer Patcher Engine is not run`() {
        for (version in listOf("0.1.1", "1.0.0", "0.10.0")) {
            val error = assertBlocked<SecurityException>(
                request("engine-$version", noop.copy(minPatcherEngineVersion = version)),
            )
            assertContains(error.message.orEmpty(), "requires Patcher Engine $version")
        }
    }

    @Test
    fun `the patch class index must name exactly the Patch classes of the bundle`() {
        val extra = classBytes(NoopPatch::class, UnlockPremiumPatch::class, FixturePatch::class)
        val partial = noop.copy(
            patchClasses = extra,
            undeclaredEntries = mapOf("patches.idx" to "fixture.patches.NoopPatch\n".toByteArray()),
        )
        val error = assertBlocked<SecurityException>(request("index-partial", partial))
        assertContains(error.message.orEmpty(), "patch class index")
    }

    @Test
    fun `output may not overwrite an input`() {
        val base = request("overwrite", unlock)
        assertThrows<IllegalArgumentException> { run(base.copy(outputApkPath = targetApk)) }
        assertThrows<IllegalArgumentException> { run(base.copy(auditSidecarOutput = base.bundlePath)) }
    }
}
