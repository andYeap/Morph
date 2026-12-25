package app.morph.patcher.resources

import app.morph.patcher.api.ResourceEditor
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.model.ResourceEntry
import java.io.ByteArrayInputStream
import java.nio.file.Path
import java.util.zip.ZipFile

/**
 * On-request ARSC & Binary AndroidManifest editor built on top of `ARSCLib` (zero `aapt2`).
 *
 * Neither `resources.arsc` nor `AndroidManifest.xml` is decoded until a Patch (or Fingerprint
 * resource lookup) explicitly requests it, and only mutated chunks are re-encoded incrementally.
 */
class IncrementalResourceEditor(
    private val apkPath: Path,
) : ResourceEditor {

    private companion object {
        const val ATTR_NAME = 0x01010003
        const val ATTR_VALUE = 0x01010024
    }

    private var tableLoaded: Boolean = false
    private var tableBlock: TableBlock? = null
    private var tableDirty: Boolean = false

    private var manifestLoaded: Boolean = false
    private var manifestBlock: AndroidManifestBlock? = null
    private var manifestDirty: Boolean = false

    val isTableDirty: Boolean
        get() = tableDirty

    val isManifestDirty: Boolean
        get() = manifestDirty

    val isTableDecoded: Boolean
        get() = tableLoaded

    val isManifestDecoded: Boolean
        get() = manifestLoaded

    private fun ensureTableLoaded(): TableBlock? {
        if (!tableLoaded) {
            tableLoaded = true
            ZipFile(apkPath.toFile()).use { zip ->
                val entry = zip.getEntry("resources.arsc") ?: return null
                zip.getInputStream(entry).use { input ->
                    val bytes = input.readBytes()
                    tableBlock = TableBlock.load(ByteArrayInputStream(bytes))
                }
            }
        }
        return tableBlock
    }

    private fun ensureManifestLoaded(): AndroidManifestBlock? {
        if (!manifestLoaded) {
            manifestLoaded = true
            ZipFile(apkPath.toFile()).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return null
                zip.getInputStream(entry).use { input ->
                    val bytes = input.readBytes()
                    manifestBlock = AndroidManifestBlock.load(ByteArrayInputStream(bytes))
                }
            }
        }
        return manifestBlock
    }

    private fun findResource(typeName: String, entryName: String): ResourceEntry? =
        ensureTableLoaded()?.listPackages()?.firstNotNullOfOrNull { pkg ->
            pkg.getResource(typeName, entryName)?.takeIf { it.isDefined }
        }

    override fun resolveResourceId(typeName: String, entryName: String): Int? =
        findResource(typeName, entryName)?.resourceId

    override fun getStringResource(entryName: String): String? =
        findResource("string", entryName)?.any()?.valueAsString

    /** Replaces the value in every configuration so no locale keeps the original text. */
    override fun setStringResource(entryName: String, newValue: String): Boolean {
        val entries = findResource("string", entryName)?.filter { !it.isNull && it.isScalar }.orEmpty()
        if (entries.isEmpty()) return false
        entries.forEach { it.setValueAsString(newValue) }
        tableDirty = true
        return true
    }

    override fun setManifestMetaData(name: String, value: String) {
        val manifest = ensureManifestLoaded()
            ?: throw IllegalStateException("APK is missing AndroidManifest.xml")
        val application = manifest.getOrCreateApplicationElement()
        val metaData = application.getElements("meta-data").asSequence()
            .map { it as ResXmlElement }
            .firstOrNull { it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString == name }
            ?: application.newElement("meta-data").also {
                it.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(name)
            }
        metaData.getOrCreateAndroidAttribute("value", ATTR_VALUE).setValueAsString(value)
        manifestDirty = true
    }

    fun encodeModifiedResourcesArsc(): ByteArray? {
        if (!tableDirty) return null
        val table = tableBlock ?: return null
        table.refresh()
        return table.bytes
    }

    fun encodeModifiedManifest(): ByteArray? {
        if (!manifestDirty) return null
        val manifest = manifestBlock ?: return null
        manifest.refresh()
        return manifest.bytes
    }
}
