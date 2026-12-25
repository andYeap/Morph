package app.morph.patcher.audit

import app.morph.patcher.engine.SecurityAuditVerdict
import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.PatchBundleSpec
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.addComponent
import app.morph.patcher.fixtures.addPermission
import app.morph.patcher.fixtures.auditCandidate
import app.morph.patcher.fixtures.editManifest
import app.morph.patcher.fixtures.rewriteApk
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import app.morph.patcher.fixtures.DUMMY_SO
import app.morph.patcher.fixtures.MAIN_CLASS
import app.morph.patcher.fixtures.PREMIUM_CLASS
import app.morph.patcher.fixtures.SECOND_DEX_CLASS
import app.morph.patcher.fixtures.buildSharedObject
import app.morph.patcher.fixtures.constString
import app.morph.patcher.fixtures.dexClass
import app.morph.patcher.fixtures.extensionDex
import app.morph.patcher.fixtures.invoke
import app.morph.patcher.fixtures.newInstanceOf
import app.morph.patcher.fixtures.readDexClasses
import app.morph.patcher.fixtures.readZip
import app.morph.patcher.fixtures.returnBoolean
import app.morph.patcher.fixtures.writeDex
import java.nio.file.Files
import java.security.MessageDigest
import com.reandroid.arsc.chunk.TableBlock
import java.io.ByteArrayInputStream
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class SecurityAuditTest {
    private lateinit var dir: Path
    private lateinit var target: Path
    private val spec = PatchBundleSpec(patchClasses = emptyMap(), patchIds = listOf("noop"), maxAddedClasses = 1)
    private var counter = 0

    @BeforeAll
    fun prepare(@TempDir shared: Path) {
        dir = shared
        target = TargetApkSpec().writeTo(dir.resolve("target.apk"), DeveloperSigner())
    }

    private fun audit(changes: Map<String, ByteArray?>, spec: PatchBundleSpec = this.spec): SecurityAuditVerdict {
        val candidate = rewriteApk(target, dir.resolve("candidate-${counter++}.apk"), changes)
        return SecurityAudit().audit(auditCandidate(target, candidate, spec))
    }

    private fun manifest(spec: PatchBundleSpec = this.spec, edit: (AndroidManifestBlock) -> Unit) =
        audit(mapOf("AndroidManifest.xml" to editManifest(target, edit)), spec)

    private fun approved(verdict: SecurityAuditVerdict): SecurityAuditReport {
        val result = verdict as? SecurityAuditVerdict.Approved ?: fail("expected approval, got ${(verdict as SecurityAuditVerdict.Rejected).findings}")
        assertEquals(AuditStatus.PASSED, result.metadata.status)
        return result.metadata.report ?: fail("approval carries no report")
    }

    private fun assertRejected(verdict: SecurityAuditVerdict, vararg expected: String) {
        val findings = (verdict as? SecurityAuditVerdict.Rejected)?.findings ?: fail("expected rejection, got approval")
        val text = findings.joinToString("\n")
        for (fragment in expected) assertContains(text, fragment)
    }

    @Test
    fun `identical candidate passes`() {
        val report = approved(audit(emptyMap()))
        assertTrue(report.permissionsAdded.isEmpty() && report.nativeLibraryChanges.isEmpty())
    }

    @Test
    fun `new permission must be declared`() {
        val sms = "android.permission.READ_SMS"
        assertRejected(manifest { it.addPermission(sms) }, sms, "sensitive")
        assertRejected(manifest { it.addPermission("com.example.CUSTOM") }, "com.example.CUSTOM")
        val report = approved(manifest(spec.copy(allowedPermissions = listOf(sms))) { it.addPermission(sms) })
        assertEquals(listOf(sms), report.permissionsAdded)
    }

    @Test
    fun `new exported component or intent-filter must be declared`() {
        for (tag in listOf("activity", "service", "receiver", "provider", "activity-alias")) {
            assertRejected(manifest { it.addComponent(tag, "com.example.extension.Evil", true) }, tag, "com.example.extension.Evil")
        }
        // An intent-filter exports a component on older targets even without the attribute.
        assertRejected(
            manifest { it.addComponent("receiver", ".Evil", null).newElement("intent-filter") },
            "com.example.target.Evil",
        )
        assertRejected(manifest { it.addComponent("service", "com.example.Hidden", false) }, "com.example.Hidden")
        val allowed = spec.copy(allowedExportedComponents = listOf("com.example.extension.Ok"))
        val report = approved(manifest(allowed) { it.addComponent("receiver", "com.example.extension.Ok", true) })
        assertEquals(listOf("receiver com.example.extension.Ok"), report.componentsAdded)
    }

    @Test
    fun `any other Manifest change is refused`() {
        assertRejected(
            manifest {
                it.getOrCreateApplicationElement().getOrCreateAndroidAttribute("debuggable", 0x0101000f).setValueAsBoolean(true)
            },
            "application",
        )
        assertRejected(
            manifest { it.manifestElement.newElement("instrumentation") },
            "instrumentation",
        )
        assertRejected(manifest { it.packageName = "com.other" }, "manifest")
        assertRejected(audit(mapOf("AndroidManifest.xml" to "<manifest/>".toByteArray())), "AndroidManifest.xml")
        assertRejected(audit(mapOf("AndroidManifest.xml" to null)), "AndroidManifest.xml")
    }

    @Test
    fun `unreadable candidate is rejected instead of passing`() {
        val junk = dir.resolve("junk.apk").also { java.nio.file.Files.write(it, byteArrayOf(1, 2, 3)) }
        assertRejected(SecurityAudit().audit(auditCandidate(target, junk, spec)), "could not")
    }

    private fun extension(dex: ByteArray, spec: PatchBundleSpec = this.spec): SecurityAuditVerdict {
        val declared = spec.copy(runtimeExtensions = mapOf("extensions/helper.mre" to dex))
        val original = readDexClasses(readZip(target).getValue("classes2.dex"))
        val merged = writeDex(*(original + readDexClasses(dex)).toTypedArray())
        return audit(mapOf("classes2.dex" to merged), declared)
    }

    @Test
    fun `new classes must stay within the declared count and prefixes`() {
        val report = approved(extension(extensionDex()))
        assertEquals(listOf("com.example.extension.Helper"), report.addedClasses)
        assertRejected(extension(extensionDex(), spec.copy(maxAddedClasses = 0)), "maxAddedClasses=0")
        assertRejected(
            extension(extensionDex(), spec.copy(maxAddedClasses = 1, allowedClassPrefixes = emptyList())),
            "class prefixes",
        )
        // A prefix ends at a package boundary.
        assertRejected(
            extension(extensionDex(), spec.copy(maxAddedClasses = 1, allowedClassPrefixes = listOf("com.example.ext"))),
            "class prefixes",
        )
    }

    @Test
    fun `dynamic loading, process execution, native loading, and reflection are refused`() {
        val cases = mapOf(
            newInstanceOf("Ldalvik/system/DexClassLoader;") to "dalvik.system.DexClassLoader",
            newInstanceOf("Ldalvik/system/InMemoryDexClassLoader;") to "dalvik.system.InMemoryDexClassLoader",
            newInstanceOf("Ldalvik/system/PathClassLoader;") to "dalvik.system.PathClassLoader",
            invoke("Ljava/lang/Runtime;", "exec") to "java.lang.Runtime.exec",
            newInstanceOf("Ljava/lang/ProcessBuilder;") to "java.lang.ProcessBuilder",
            invoke("Ljava/lang/System;", "loadLibrary") to "java.lang.System.loadLibrary",
            invoke("Ljava/lang/Class;", "forName") to "java.lang.Class.forName",
            invoke("Ljava/lang/reflect/Method;", "invoke") to "java.lang.reflect.Method.invoke",
        )
        for ((instruction, expected) in cases) assertRejected(extension(extensionDex(instruction)), expected)
    }

    @Test
    fun `loading classes through a ClassLoader subclass is refused`() {
        val loader = "Lcom/example/extension/Loader;"
        val base = "Lcom/example/extension/Base;"
        val two = spec.copy(maxAddedClasses = 3)
        for (member in listOf("loadClass", "defineClass", "findSystemClass")) {
            val dex = writeDex(
                dexClass(base, superclass = "Ljava/lang/ClassLoader;"),
                dexClass(loader, superclass = base),
                dexClass("Lcom/example/extension/Helper;", listOf(invoke(loader, member)) + returnBoolean(false)),
            )
            assertRejected(extension(dex, two), "dynamic code loading via com.example.extension.Loader.$member")
        }
    }

    @Test
    fun `a native method needs a changed library and a newly added class`() {
        val path = "lib/arm64-v8a/libnew.so"
        val library = Files.readAllBytes(buildSharedObject(dir.resolve("native"), "clean"))
        val declared = spec.copy(allowedNativeLibraries = listOf(path))
        val helper = "Lcom/example/extension/Helper;"
        val extensionDex = writeDex(dexClass(helper, nativeMethod = "run"))
        val original = readDexClasses(readZip(target).getValue("classes2.dex"))
        val merged = writeDex(*(original + readDexClasses(extensionDex)).toTypedArray())
        val withExtension = declared.copy(runtimeExtensions = mapOf("extensions/helper.mre" to extensionDex))

        approved(audit(mapOf("classes2.dex" to merged, path to library), withExtension))
        // Mendeklarasikan library yang tidak disentuh kandidat tidak membuka apa pun.
        assertRejected(audit(mapOf("classes2.dex" to merged), withExtension), "new native method")
        // Library yang berubah pun tidak mengizinkan method native baru di kelas milik aplikasi.
        val hooked = writeDex(dexClass(MAIN_CLASS, nativeMethod = "run"))
        val second = readDexClasses(readZip(target).getValue("classes2.dex"))
        assertRejected(
            audit(
                mapOf(
                    "classes.dex" to writeDex(dexClass(PREMIUM_CLASS)),
                    "classes2.dex" to writeDex(*(second + readDexClasses(hooked)).toTypedArray()),
                    path to library,
                ),
                declared,
            ),
            "new native method in $MAIN_CLASS",
        )
    }

    @Test
    fun `network literals must name a declared host`() {
        val literals = listOf(
            "https://evil.example", "HTTP://evil.example/a", "ws://evil.example", "wss://evil.example:443/x",
            "https://api.example.com@evil.example/", "https://evil.example\\@api.example.com", "https://%s/path",
            "https://", "ftp://evil.example", "//evil.example/x", "evil.example", "203.0.113.7", "connect 203.0.113.7 now",
            "2001:db8::1",
        )
        val allowed = spec.copy(allowedNetworkHosts = listOf("api.example.com"))
        for (literal in literals) {
            assertRejected(extension(extensionDex(constString(literal)), allowed), "network endpoint")
        }
        val report = approved(extension(extensionDex(constString("https://API.example.com/v1")), allowed))
        assertEquals(listOf("api.example.com"), report.networkHosts)
        for (harmless in listOf("com.example.app", "content://com.example/x", "12:30:45", "version 1.2.3", "a.b.c")) {
            approved(extension(extensionDex(constString(harmless))))
        }
        assertRejected(extension(extensionDex(invoke("Ljava/net/URL;", "openConnection"))), "network API")
    }

    @Test
    fun `a host under any TLD is refused while class and package names still pass`() {
        val allowed = spec.copy(allowedNetworkHosts = listOf("api.example.com"))
        val socket = invoke("Ljava/net/Socket;", "<init>")
        for (host in listOf("evil.me", "evil.id", "evil.app", "evil.sh", "evil.ai", "EVIL.ID", "a.evil.co.id", "xn--e1afmkfd.xn--p1ai")) {
            assertRejected(extension(extensionDex(constString(host)), allowed), "network endpoint '$host'")
            assertRejected(extension(extensionDex(constString(host), socket), allowed), "network endpoint '$host'")
        }
        // Nama mirip paket hanya dianggap nama selama kode baru tidak bisa membuka koneksi sendiri.
        assertRejected(extension(extensionDex(constString("com.evil.id"), socket), allowed), "network endpoint 'com.evil.id'")
        for (name in listOf(
            "com.example.app", "androidx.core.app", "android.permission.INTERNET", "com.example.MainActivity",
            "android.intent.action.VIEW", "java.lang.String", "kotlin.jvm.internal", "Ljava/lang/String;",
        )) {
            approved(extension(extensionDex(constString(name))))
        }
        approved(extension(extensionDex(constString("api.example.com"), socket), allowed))
    }

    @Test
    fun `code added to an existing class is audited, untouched app code is not`() {
        val risky = dexClass(MAIN_CLASS, listOf(constString("https://evil.example")) + returnBoolean(false))
        val second = readDexClasses(readZip(target).getValue("classes2.dex"))
        assertRejected(
            audit(mapOf("classes2.dex" to writeDex(*(second + risky).toTypedArray()), "classes.dex" to writeDex(dexClass(PREMIUM_CLASS)))),
            "https://evil.example", MAIN_CLASS,
        )

        // The app itself already ships this URL, so an unchanged method is not a finding.
        val shipped = TargetApkSpec(extraEntries = mapOf("lib/arm64-v8a/libfixture.so" to DUMMY_SO))
            .writeTo(dir.resolve("shipped-base.apk"), DeveloperSigner())
        val withUrl = rewriteApk(shipped, dir.resolve("shipped.apk"), mapOf("classes2.dex" to writeDex(risky)))
        val rewritten = writeDex(dexClass(SECOND_DEX_CLASS), risky)
        val candidate = rewriteApk(withUrl, dir.resolve("shipped-candidate.apk"), mapOf("classes2.dex" to rewritten))
        val added = spec.copy(maxAddedClasses = 1, allowedClassPrefixes = listOf("com.example.target"))
        approved(SecurityAudit().audit(auditCandidate(withUrl, candidate, added)))
    }

    @Test
    fun `a Runtime Extension may not replace a Target APK class`() {
        val replacement = writeDex(dexClass(MAIN_CLASS, returnBoolean(true)))
        val declared = spec.copy(runtimeExtensions = mapOf("extensions/helper.mre" to replacement))
        assertRejected(audit(emptyMap(), declared), "replaces the Target APK class com.example.target.Main")
        val sneaky = spec.copy(runtimeExtensions = mapOf("classes.dex" to extensionDex()))
        assertRejected(audit(emptyMap(), sneaky), "not a .mre entry")
    }

    @Test
    fun `entries no Patch can write are refused`() {
        assertRejected(audit(mapOf("assets/payload.bin" to byteArrayOf(1))), "assets/payload.bin")
        assertRejected(audit(mapOf("classes9.dex" to extensionDex())), "classes9.dex")
        assertRejected(audit(mapOf("classes2.dex" to null)), "was removed")
        assertRejected(audit(mapOf("classes.dex" to byteArrayOf(1, 2, 3))), "could not")
    }

    @Test
    fun `any native library change needs a declaration and a clean ELF header`() {
        val work = dir.resolve("elf")
        val clean = Files.readAllBytes(buildSharedObject(work, "clean"))
        val path = "lib/arm64-v8a/libnew.so"
        val declared = spec.copy(allowedNativeLibraries = listOf(path))

        assertRejected(audit(mapOf(path to clean)), "added without declaration: $path")
        val report = approved(audit(mapOf(path to clean), declared))
        assertEquals(listOf(NativeLibraryChange(path, "added", sha256(clean))), report.nativeLibraryChanges)

        val existing = "lib/arm64-v8a/libfixture.so"
        assertRejected(audit(mapOf(existing to null)), "removed without declaration: $existing")
        assertRejected(audit(mapOf(existing to DUMMY_SO + 1)), "modified without declaration: $existing")

        fun bad(name: String, expected: String, bytes: Path) =
            assertRejected(audit(mapOf(path to Files.readAllBytes(bytes)), declared), expected)
        bad("init", ".init_array", buildSharedObject(work, "init", constructor = true))
        bad("needed", "foreign DT_NEEDED: libevil.so", buildSharedObject(work, "needed", needed = "libevil.so"))
        bad("runpath", "dangerous DT_RUNPATH: /data/local/tmp", buildSharedObject(work, "runpath", runpath = "/data/local/tmp"))
        bad("rpath", "dangerous DT_RPATH: /sdcard", buildSharedObject(work, "rpath", rpath = "/sdcard"))
        approved(audit(mapOf(path to Files.readAllBytes(buildSharedObject(work, "system", needed = "liblog.so"))), declared))

        for (broken in listOf(DUMMY_SO, clean.copyOf(200), "not an elf".toByteArray())) {
            assertRejected(audit(mapOf(path to broken), declared), "unreadable ELF header")
        }
        assertRejected(
            audit(mapOf("lib/armeabi-v7a/libnew.so" to clean), spec.copy(allowedNativeLibraries = listOf("lib/armeabi-v7a/libnew.so"))),
            "64-bit ABI",
        )
    }

    private fun sha256(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun resources(edit: (TableBlock) -> Unit): ByteArray {
        val table = TableBlock.load(ByteArrayInputStream(readZip(target).getValue("resources.arsc")))
        edit(table)
        table.refresh()
        return table.bytes
    }

    @Test
    fun `only string resources may change, and new strings are scanned`() {
        fun string(value: String) = resources {
            it.listPackages().single().getResource("string", "premium_title").forEach { e -> e.setValueAsString(value) }
        }
        approved(audit(mapOf("resources.arsc" to string("Premium"))))
        assertRejected(audit(mapOf("resources.arsc" to string("https://evil.example"))), "https://evil.example")
        assertRejected(
            audit(mapOf("resources.arsc" to resources {
                it.listPackages().single().getOrCreate("", "bool", "open").setValueAsBoolean(true)
            })),
            "only string values may change",
        )
        assertRejected(audit(mapOf("resources.arsc" to byteArrayOf(1, 2, 3, 4))), "could not")
        assertRejected(audit(mapOf("resources.arsc" to null)), "resources.arsc")
    }
}
