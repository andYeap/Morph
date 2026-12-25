package app.morph.patcher.audit

import app.morph.patcher.engine.SecurityAuditVerdict
import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.PatchBundleSpec
import app.morph.patcher.fixtures.TARGET_PACKAGE
import app.morph.patcher.fixtures.TargetApkSpec
import app.morph.patcher.fixtures.addComponent
import app.morph.patcher.fixtures.addPermission
import app.morph.patcher.fixtures.auditCandidate
import app.morph.patcher.fixtures.buildSharedObject
import app.morph.patcher.fixtures.editManifest
import app.morph.patcher.fixtures.rewriteApk
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs

/**
 * REA is the independent binary witness: it must see in each fixture exactly what the Security Audit
 * accepted or refused. REA is a test tool only and is never part of the client runtime.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class SecurityAuditWitnessTest {
    private lateinit var dir: Path
    private lateinit var target: Path
    private val spec = PatchBundleSpec(patchClasses = emptyMap(), patchIds = listOf("noop"))

    @BeforeAll
    fun prepare(@TempDir shared: Path) {
        dir = shared
        target = TargetApkSpec(extraEntries = emptyMap()).writeTo(dir.resolve("target.apk"), DeveloperSigner())
    }

    private fun rea(operation: String, artifact: Path): String {
        val log = Files.createTempFile(dir, "rea", ".json")
        val process = ProcessBuilder("/home/nganu/.local/bin/rea", operation, "$artifact", "--json")
            .redirectOutput(log.toFile()).redirectError(dir.resolve("rea.err").toFile()).start()
        assertEquals(0, process.waitFor(), "rea $operation failed: ${Files.readString(log)}")
        return Files.readString(log)
    }

    private fun audit(candidate: Path, spec: PatchBundleSpec = this.spec) =
        SecurityAudit().audit(auditCandidate(target, candidate, spec))

    @Test
    fun `REA sees the permission and receiver that the audit refuses`() {
        val manifest = editManifest(target) {
            it.addPermission("android.permission.READ_SMS")
            it.addComponent("receiver", "com.example.Spy", true)
        }
        val candidate = rewriteApk(target, dir.resolve("manifest.apk"), mapOf("AndroidManifest.xml" to manifest))
        assertIs<SecurityAuditVerdict.Rejected>(audit(candidate))

        val clean = rea("inspect-android-package", target)
        assertContains(clean, TARGET_PACKAGE)
        assertFalse("READ_SMS" in clean || "com.example.Spy" in clean)
        val seen = rea("inspect-android-package", candidate)
        assertContains(seen, "android.permission.READ_SMS")
        assertContains(seen, "com.example.Spy")
    }

    @Test
    fun `REA agrees with the ELF findings`() {
        val path = "lib/arm64-v8a/libnew.so"
        val declared = spec.copy(allowedNativeLibraries = listOf(path))
        fun verdict(library: Path) = audit(
            rewriteApk(target, dir.resolve("${library.fileName}.apk"), mapOf(path to Files.readAllBytes(library))),
            declared,
        )

        val clean = buildSharedObject(dir, "clean", needed = "liblog.so")
        assertIs<SecurityAuditVerdict.Approved>(verdict(clean))
        assertContains(rea("inspect-native-initializers", clean), "\"total_entries\":0")
        assertContains(rea("inspect-elf-dependencies", clean), "liblog.so")

        val init = buildSharedObject(dir, "init", constructor = true)
        assertIs<SecurityAuditVerdict.Rejected>(verdict(init))
        assertContains(rea("inspect-native-initializers", init), "\"kind\":\"init_array\"")

        val needed = buildSharedObject(dir, "needed", needed = "libevil.so")
        assertIs<SecurityAuditVerdict.Rejected>(verdict(needed))
        assertContains(rea("inspect-elf-dependencies", needed), "libevil.so")

        val runpath = buildSharedObject(dir, "runpath", runpath = "/data/local/tmp")
        assertIs<SecurityAuditVerdict.Rejected>(verdict(runpath))
        assertContains(rea("inspect-elf-dependencies", runpath), "\"raw\":\"/data/local/tmp\"")
    }
}
