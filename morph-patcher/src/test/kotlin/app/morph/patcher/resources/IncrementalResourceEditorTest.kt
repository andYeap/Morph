package app.morph.patcher.resources

import app.morph.patcher.fixtures.DeveloperSigner
import app.morph.patcher.fixtures.TargetApkSpec
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IncrementalResourceEditorTest {
    @Test
    fun `decodes on request and encodes only what changed`(@TempDir dir: Path) {
        val editor = IncrementalResourceEditor(TargetApkSpec().writeTo(dir.resolve("target.apk"), DeveloperSigner()))
        assertFalse(editor.isTableDecoded || editor.isManifestDecoded)
        assertNull(editor.encodeModifiedResourcesArsc())

        assertEquals(0x7f, assertNotNull(editor.resolveResourceId("string", "premium_title")) ushr 24)
        assertNull(editor.resolveResourceId("string", "missing"))
        assertNull(editor.resolveResourceId("drawable", "premium_title"))
        assertFalse(editor.setStringResource("missing", "x"))
        assertTrue(editor.isTableDecoded)
        assertFalse(editor.isManifestDecoded)
        assertNull(editor.encodeModifiedResourcesArsc(), "reading must not re-encode")

        assertEquals("Fixture", editor.getStringResource("app_name"))
        assertTrue(editor.setStringResource("app_name", "Changed"))
        assertEquals("Changed", editor.getStringResource("app_name"))
        assertNotNull(editor.encodeModifiedResourcesArsc())
        assertNull(editor.encodeModifiedManifest())
    }
}
