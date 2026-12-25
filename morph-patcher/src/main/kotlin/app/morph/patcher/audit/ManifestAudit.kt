package app.morph.patcher.audit

import app.morph.patcher.bundle.DeclaredCapabilities
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlAttribute
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream

private const val ATTR_LABEL = 0x01010001
private const val ATTR_NAME = 0x01010003
private const val ATTR_EXPORTED = 0x01010010
private const val ATTR_DESCRIPTION = 0x01010020
private const val ATTR_VALUE = 0x01010024
private const val ATTR_MAX_SDK = 0x01010271

private val COMPONENT_TAGS = setOf("activity", "activity-alias", "service", "receiver", "provider")
private val PERMISSION_TAGS = setOf("uses-permission", "uses-permission-sdk-23")

private val SENSITIVE_PERMISSION_MARKERS = listOf(
    "SMS", "MMS", "CONTACTS", "ACCOUNTS", "CALENDAR", "CALL_LOG", "PHONE", "CALL", "CAMERA", "RECORD_AUDIO",
    "LOCATION", "STORAGE", "MEDIA_", "INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "ACCESSIBILITY", "BODY_SENSORS",
    "DEVICE_ADMIN", "QUERY_ALL_PACKAGES", "NOTIFICATION_LISTENER", "USAGE_STATS",
)

internal data class ManifestAttribute(val id: Int, val name: String, val type: String, val value: String) {
    val key: String get() = if (id != 0) "0x%08x".format(id) else name
}

internal data class ManifestNode(
    val tag: String,
    val attributes: List<ManifestAttribute>,
    val children: List<ManifestNode>,
) {
    fun attribute(id: Int): ManifestAttribute? = attributes.firstOrNull { it.id == id }

    /** Order-independent text form; line numbers and string pool indices do not take part. */
    val canonical: String by lazy {
        val own = attributes.map { "${it.key}=${it.type}:${it.value.length}:${it.value}" }.sorted()
        "<$tag $own ${children.map { it.canonical }.sorted()}>"
    }

    fun walk(): Sequence<ManifestNode> = sequenceOf(this) + children.asSequence().flatMap { it.walk() }
}

internal class ManifestAuditResult(
    val permissionsAdded: List<String>,
    val componentsAdded: List<String>,
    /** Strings that entered the Manifest through `meta-data`, to be scanned for network endpoints. */
    val newMetaDataValues: List<String>,
    /** Resource IDs the Manifest depends on for behaviour (everything but labels and descriptions). */
    val referencedResources: Set<Int>,
)

internal object ManifestAudit {
    fun parse(bytes: ByteArray): ManifestNode = try {
        read(bytes)
    } catch (e: Exception) {
        throw IllegalArgumentException("Unreadable AndroidManifest.xml: ${e.message}", e)
    }

    private fun read(bytes: ByteArray): ManifestNode {
        val document = AndroidManifestBlock.load(ByteArrayInputStream(bytes))
        val roots = document.getElements().asSequence().map { it as ResXmlElement }.toList()
        val root = roots.singleOrNull()?.takeIf { it.getName(false) == "manifest" }
            ?: throw IllegalArgumentException("AndroidManifest.xml must have exactly one <manifest> root element")
        return node(root)
    }

    private fun node(element: ResXmlElement): ManifestNode {
        val attributes = element.attributes.asSequence().map(::attribute).toList()
        require(attributes.map { it.key }.distinct().size == attributes.size) {
            "AndroidManifest.xml repeats an attribute on <${element.getName(false)}>"
        }
        return ManifestNode(
            element.getName(true),
            attributes,
            element.getElements().asSequence().map { node(it as ResXmlElement) }.toList(),
        )
    }

    private fun attribute(source: ResXmlAttribute): ManifestAttribute {
        val type = source.valueType
        val value = if (type == ValueType.STRING) source.valueAsString.orEmpty() else source.data.toString()
        return ManifestAttribute(source.nameId, source.getName(true), type.name, value)
    }

    fun referencedResources(root: ManifestNode): Set<Int> = root.walk()
        .flatMap { it.attributes.asSequence() }
        .filter { "REFERENCE" in it.type || it.type == ValueType.ATTRIBUTE.name }
        .filter { it.id != ATTR_LABEL && it.id != ATTR_DESCRIPTION }
        .mapNotNull { it.value.toIntOrNull() }
        .toSet()

    fun compare(
        before: ManifestNode,
        after: ManifestNode,
        capabilities: DeclaredCapabilities,
        findings: MutableList<String>,
    ): ManifestAuditResult {
        val permissions = sortedSetOf<String>()
        val components = mutableListOf<String>()
        val metaValues = mutableListOf<String>()
        val packageName = after.attributes.firstOrNull { it.id == 0 && it.name == "package" }?.value.orEmpty()

        if (before.attributes.sortedBy { it.key } != after.attributes.sortedBy { it.key }) {
            findings += "Manifest: attributes of <manifest> changed"
        }

        val (oldApps, oldTop) = before.children.partition { it.tag == "application" }
        val (newApps, newTop) = after.children.partition { it.tag == "application" }
        if (oldApps.size > 1 || newApps.size > 1) findings += "Manifest: more than one <application> element"

        val (removedTop, addedTop) = difference(oldTop, newTop)
        val oldPermissionNames = oldTop.filter { it.tag in PERMISSION_TAGS }.mapNotNull { it.attribute(ATTR_NAME)?.value }
        for (node in addedTop) {
            val name = node.attribute(ATTR_NAME)?.value
            val plain = node.tag in PERMISSION_TAGS && !name.isNullOrBlank() && node.children.isEmpty() &&
                node.attributes.all { it.id == ATTR_NAME || it.id == ATTR_MAX_SDK }
            if (!plain) {
                findings += "Manifest: new or changed <${node.tag}> ${name.orEmpty()}"
            } else if (name !in capabilities.allowedPermissions) {
                val kind = if (isSensitive(name!!)) "sensitive permission" else "permission"
                val verb = if (name in oldPermissionNames) "widened" else "new"
                findings += "Manifest: $verb $kind $name is not declared in the Capability Manifest"
            } else {
                permissions += name!!
            }
        }
        // Dropping a permission request only takes privileges away; dropping anything else may remove a guard.
        for (node in removedTop.filter { it.tag !in PERMISSION_TAGS }) {
            findings += "Manifest: <${node.tag}> ${node.attribute(ATTR_NAME)?.value.orEmpty()} removed or changed"
        }

        val oldApp = oldApps.firstOrNull() ?: ManifestNode("application", emptyList(), emptyList())
        val newApp = newApps.firstOrNull() ?: ManifestNode("application", emptyList(), emptyList())
        if (oldApp.attributes.sortedBy { it.key } != newApp.attributes.sortedBy { it.key }) {
            findings += "Manifest: attributes of <application> changed"
        }

        fun resolve(name: String) = when {
            name.startsWith(".") -> packageName + name
            '.' !in name -> "$packageName.$name"
            else -> name
        }

        val (removed, added) = difference(oldApp.children, newApp.children)
        val unmatched = removed.toMutableList()
        fun takeOld(node: ManifestNode): ManifestNode? {
            val name = node.attribute(ATTR_NAME)?.value ?: return null
            val index = unmatched.indexOfFirst { it.tag == node.tag && it.attribute(ATTR_NAME)?.value == name }
            return if (index < 0) null else unmatched.removeAt(index)
        }

        fun metaData(nodes: List<ManifestNode>) {
            for (node in nodes) {
                if (node.children.isNotEmpty()) findings += "Manifest: <meta-data> with child elements"
                node.attribute(ATTR_VALUE)?.takeIf { it.type == ValueType.STRING.name }?.let { metaValues += it.value }
            }
        }

        for (node in added) {
            val old = takeOld(node)
            val name = node.attribute(ATTR_NAME)?.value
            when {
                node.tag == "meta-data" -> metaData(listOf(node))
                node.tag in COMPONENT_TAGS && !name.isNullOrBlank() -> {
                    val component = resolve(name)
                    val declared = component in capabilities.allowedExportedComponents
                    val label = "${node.tag} $component"
                    node.walk().filter { it.tag == "meta-data" }.forEach { metaData(listOf(it)) }
                    if (old == null) {
                        if (declared) {
                            components += label
                        } else {
                            val exported = if (isExported(node)) "exported " else ""
                            findings += "Manifest: new ${exported}component $label is not declared in the Capability Manifest"
                        }
                    } else {
                        compareComponent(old, node, label, declared, findings, components)
                    }
                }
                else -> findings += "Manifest: new or changed <${node.tag}> inside <application>"
            }
        }
        for (node in unmatched) {
            findings += "Manifest: <${node.tag}> ${node.attribute(ATTR_NAME)?.value.orEmpty()} removed or changed"
        }

        return ManifestAuditResult(permissions.toList(), components, metaValues, referencedResources(after))
    }

    private fun compareComponent(
        old: ManifestNode,
        new: ManifestNode,
        label: String,
        declared: Boolean,
        findings: MutableList<String>,
        components: MutableList<String>,
    ) {
        fun rest(node: ManifestNode) = node.attributes.filter { it.id != ATTR_EXPORTED }.sortedBy { it.key }
        fun others(node: ManifestNode) =
            node.children.filter { it.tag != "intent-filter" && it.tag != "meta-data" }.map { it.canonical }.sorted()
        if (rest(old) != rest(new) || others(old) != others(new)) findings += "Manifest: $label changed"
        val (removed, _) = difference(
            old.children.filter { it.tag == "intent-filter" || it.tag == "meta-data" },
            new.children.filter { it.tag == "intent-filter" },
        )
        if (removed.any { it.tag == "intent-filter" }) findings += "Manifest: $label lost an intent-filter"
        val newFilters = difference(
            old.children.filter { it.tag == "intent-filter" },
            new.children.filter { it.tag == "intent-filter" },
        ).second
        val exportChanged = old.attribute(ATTR_EXPORTED)?.let { it.type to it.value } !=
            new.attribute(ATTR_EXPORTED)?.let { it.type to it.value }
        if (newFilters.isNotEmpty() || exportChanged) {
            if (declared) {
                components += label
            } else {
                val what = if (newFilters.isNotEmpty()) "new intent-filter" else "changed exported flag"
                findings += "Manifest: $what on $label is not declared in the Capability Manifest"
            }
        }
    }

    private fun isExported(node: ManifestNode): Boolean {
        val exported = node.attribute(ATTR_EXPORTED)
            ?: return node.tag == "provider" || node.children.any { it.tag == "intent-filter" }
        return exported.value != "0"
    }

    private fun isSensitive(permission: String): Boolean {
        val name = permission.substringAfterLast('.')
        return SENSITIVE_PERMISSION_MARKERS.any { it in name }
    }

    /** Multiset difference by canonical form: (only in [before], only in [after]). */
    private fun difference(
        before: List<ManifestNode>,
        after: List<ManifestNode>,
    ): Pair<List<ManifestNode>, List<ManifestNode>> {
        val remaining = before.toMutableList()
        val added = after.filter { node ->
            val index = remaining.indexOfFirst { it.canonical == node.canonical }
            if (index >= 0) remaining.removeAt(index)
            index < 0
        }
        return remaining to added
    }
}
