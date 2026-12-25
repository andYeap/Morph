package app.morph.nativecore

import app.morph.patcher.bundle.JsonValue
import app.morph.patcher.bundle.SimpleJson
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * REA adalah saksi biner independen untuk artefak build Native Core (Issue #2). REA hanya alat uji
 * dan tidak pernah menjadi bagian runtime klien.
 */
class NativeCoreWitnessTest {
    private val library = Path.of(System.getProperty("morph.native.library.path"))
    private val workspace = Path.of(System.getProperty("morph.workspace.root"))

    private fun rea(operation: String, work: Path): JsonValue.Obj {
        val log = work.resolve("$operation.json").toFile()
        val process = ProcessBuilder("/home/nganu/.local/bin/rea", operation, "$library", "--json")
            .redirectOutput(log).redirectError(work.resolve("rea.err").toFile()).start()
        assertEquals(0, process.waitFor(), "rea $operation failed: ${log.readText()}")
        return (SimpleJson.parse(log.readText()) as JsonValue.Obj).obj("normalized_result")
    }

    private fun JsonValue.Obj.obj(name: String) = entries.getValue(name) as JsonValue.Obj
    private fun JsonValue.Obj.items(name: String) = (entries.getValue(name) as JsonValue.Arr).items
    private fun JsonValue.Obj.objects(name: String) = items(name).map { it as JsonValue.Obj }
    private fun JsonValue.Obj.text(name: String) = (entries.getValue(name) as JsonValue.Str).value

    @Test
    fun `REA reads cargo-auditable metadata that matches the lockfile`(@TempDir work: Path) {
        val locked = Regex("""name = "([^"]+)"\nversion = "([^"]+)"""")
            .findAll(Files.readString(workspace.resolve("morph-native/Cargo.lock")))
            .map { it.groupValues[1] to it.groupValues[2] }.toSet()
        val embedded = rea("inspect-rust-binary", work).obj("auditable_metadata").objects("packages")
            .map { it.text("name") to it.text("version") }

        assertTrue(embedded.isNotEmpty() && locked.containsAll(embedded), "not in Cargo.lock: ${embedded - locked}")
        val names = embedded.map { it.first }
        assertTrue(names.containsAll(listOf("morph-native", "ed25519-dalek", "argon2", "aes-gcm")), "$names")
    }

    @Test
    fun `REA sees a hardened shared object with minimal dependencies`(@TempDir work: Path) {
        val properties = rea("inspect-binary-hardening", work).objects("images").single().objects("rows")
            .associate { it.text("property") to it.text("state") }
        assertEquals("enabled", properties["nx"])
        assertEquals("enabled", properties["relro"])
        assertEquals("disabled", properties["rpath"])
        assertEquals("disabled", properties["runpath"])
        assertEquals("enabled", properties["stripped"])

        val dependencies = rea("inspect-elf-dependencies", work)
        // Shared object sudah position independent lewat tipenya (ET_DYN); REA hanya melaporkan PIE untuk executable.
        assertEquals("shared", dependencies.text("type_name"))
        assertTrue("BIND_NOW" in dependencies.obj("dynamic").obj("flags").items("names").map { (it as JsonValue.Str).value })
        val needed = dependencies.objects("needed").map { it.text("name") }
        val system = setOf("libc.so.6", "libm.so.6", "libgcc_s.so.1", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1")
        assertTrue(needed.isNotEmpty() && system.containsAll(needed), "unexpected DT_NEEDED: $needed")
    }

    @Test
    fun `REA finds only toolchain initializers`(@TempDir work: Path) {
        val kinds = rea("inspect-native-initializers", work).objects("entries").map { it.text("kind") }
        // frame_dummy milik crtstuff dan penangkap argv milik standard library Rust. Selebihnya berarti
        // konstruktor tambahan dari proyek ini atau dependensinya.
        assertEquals(2, kinds.count { it == "init_array" }, "$kinds")
        assertEquals(0, kinds.count { it == "preinit_array" }, "$kinds")
    }

    @Test
    fun `REA sees exactly the JNI bridge functions exported`(@TempDir work: Path) {
        val bridge = Class.forName("app.morph.nativecore.NativeCoreBridge").declaredMethods
            .filter { Modifier.isNative(it.modifiers) }
            .map { "Java_app_morph_nativecore_NativeCoreBridge_${it.name}" }.toSet()
        val exported = rea("inspect-native-exports", work).objects("exports").map { it.text("name") }

        assertEquals(bridge, exported.toSet())
    }
}
