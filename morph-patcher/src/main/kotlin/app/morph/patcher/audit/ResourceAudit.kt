package app.morph.patcher.audit

import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.value.Entry
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream

/**
 * A Patch may only change string resources. Returns every new string so it can be scanned for
 * network endpoints, including style spans that live in the string pool only.
 */
internal object ResourceAudit {
    fun compare(
        before: ByteArray,
        after: ByteArray,
        manifestReferences: Set<Int>,
        findings: MutableList<String>,
    ): List<String> {
        val old = load(before)
        val new = load(after)
        val oldValues = values(old)
        val newValues = values(new)
        val strings = LinkedHashSet<String>()

        for (key in oldValues.keys - newValues.keys) {
            findings += "Resources: entry ${oldValues.getValue(key).label} removed"
        }
        for ((key, value) in newValues) {
            if (oldValues[key]?.canonical == value.canonical) continue
            if (value.string == null || value.type != "string") {
                findings += "Resources: only string values may change, but ${value.label} changed"
            } else if (key.first in reachable(manifestReferences, oldValues, newValues)) {
                findings += "Resources: ${value.label} is referenced by the Manifest and changed"
            } else {
                strings += value.string
            }
        }
        val oldPool = old.stringPool.map { it.get() }.toSet()
        new.stringPool.forEach { item -> item.get()?.takeIf { it !in oldPool }?.let(strings::add) }
        return strings.toList()
    }

    /** The Manifest may point at a string that itself points at another one. */
    private fun reachable(start: Set<Int>, vararg tables: Map<Pair<Int, String>, Value>): Set<Int> {
        val links = tables.flatMap { it.entries }.filter { it.value.reference != null }
            .groupBy({ it.key.first }, { it.value.reference!! })
        val seen = LinkedHashSet(start)
        val queue = ArrayDeque(start)
        while (queue.isNotEmpty()) {
            links[queue.removeFirst()].orEmpty().filter(seen::add).forEach(queue::add)
        }
        return seen
    }

    private class Value(
        val label: String,
        val type: String,
        val canonical: String,
        val string: String?,
        val reference: Int? = null,
    )

    private fun load(bytes: ByteArray): TableBlock = TableBlock.load(ByteArrayInputStream(bytes))
        .also { require(it.listPackages().iterator().hasNext()) { "resources.arsc has no resource package" } }

    private fun values(table: TableBlock): Map<Pair<Int, String>, Value> {
        val result = LinkedHashMap<Pair<Int, String>, Value>()
        for (resources in table.listPackages()) {
            for (resource in resources.resources) {
                for (entry in resource) {
                    if (entry.isNull) continue
                    result[resource.resourceId to entry.resConfig.toString()] = value(
                        "${resource.type}/${resource.name} (${entry.resConfig})", resource.type, entry,
                    )
                }
            }
        }
        return result
    }

    private fun value(label: String, type: String, entry: Entry): Value {
        if (entry.isScalar) {
            val scalar = entry.resValue
            val isString = scalar.valueType == ValueType.STRING
            val text = if (isString) scalar.valueAsString.orEmpty() else scalar.data.toString()
            val reference = scalar.data.takeIf { scalar.valueType == ValueType.REFERENCE }
            return Value(label, type, "${scalar.valueType}:$text", text.takeIf { isString }, reference)
        }
        val items = entry.resTableMapEntry.value.iterator().asSequence().joinToString(";") {
            val text = if (it.valueType == ValueType.STRING) it.valueAsString.orEmpty() else it.data.toString()
            "${it.nameId}=${it.valueType}:${text.length}:$text"
        }
        return Value(label, type, "map:${entry.resTableMapEntry.parentId}:$items", null)
    }
}
