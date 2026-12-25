package app.morph.patcher.resources

import app.morph.patcher.api.ResourceEditor
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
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

    override fun resolveResourceId(typeName: String, entryName: String): Int? {
        val table = ensureTableLoaded() ?: return null
        val packages = table.listPackages()
        for (pkg in packages) {
            val specTypePair = pkg.getSpecTypePair(typeName) ?: continue
            val entry = specTypePair.getEntry(entryName) ?: continue
            return entry.resourceId
        }
        return null
    }

    override fun getStringResource(entryName: String): String? {
        val table = ensureTableLoaded() ?: return null
        for (pkg in table.listPackages()) {
            val specTypePair = pkg.getSpecTypePair("string") ?: continue
            val entry = specTypePair.getEntry(entryName) ?: continue
            if (!entry.isNull) {
                return entry.valueAsString
            }
        }
        return null
    }

    override fun setStringResource(entryName: String, newValue: String): Boolean {
        val table = ensureTableLoaded() ?: return false
        for (pkg in table.listPackages()) {
            val specTypePair = pkg.getSpecTypePair("string") ?: continue
            var updated = false
            val types = specTypePair.listTypeBlocks()
            for (typeBlock in types) {
                val entry = typeBlock.getEntry(entryName) ?: continue
                if (!entry.isNull) {
                    entry.setValueAsString(newValue)
                    updated = true
                }
            }
            if (updated) {
                tableDirty = true
                return true
            }
        }
        return false
    }

    override fun setManifestMetaData(name: String, value: String) {
        val manifest = ensureManifestLoaded()
            ?: throw IllegalStateException("APK is missing AndroidManifest.xml")
        val appElem = manifest.getOrCreateApplicationElement()
        val existing = appElem.listElements("meta-data").firstOrNull { elem ->
            elem.searchAttributeByName("name")?.valueAsString == name
        }
        if (existing != null) {
            val attr = existing.getOrCreateAndroidAttribute("value", 0x01010024)
            attr.setValueAsString(value)
        } else {
            val meta = appElem.newElement("meta-data")
            val nameAttr = meta.getOrCreateAndroidAttribute("name", 0x01010003)
            nameAttr.setValueAsString(name)
            val valAttr = meta.getOrCreateAndroidAttribute("value", 0x01010024)
            valAttr.valueType = ValueType.STRING
            valAttr.setValueAsString(value)
        }
        manifestDirty = true
    }

    fun encodeModifiedResourcesArsc(): ByteArray? {
        if (!tableDirty) return null
        val table = tableBlock ?: return null
        table.refresh()
        val out = ByteArrayOutputStream()
        table.writeBytes(out)
        return out.toByteArray()
    }

    fun encodeModifiedManifest(): ByteArray? {
        if (!manifestDirty) return null
        val manifest = manifestBlock ?: return null
        manifest.refresh()
        val out = ByteArrayOutputStream()
        manifest.writeBytes(out)
        return out.toByteArray()
    }
}
