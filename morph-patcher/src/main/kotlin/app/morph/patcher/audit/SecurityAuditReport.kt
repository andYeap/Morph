package app.morph.patcher.audit

import app.morph.patcher.bundle.JsonValue

/** Verdict recorded in a Security Audit report. Only [PASSED] is ever signed into a Patched APK. */
enum class AuditStatus { PASSED, FAILED }

data class NativeLibraryChange(val path: String, val change: String, val sha256: String)

/** What the Security Audit saw in a candidate it approved. Findings never appear here: they reject. */
data class SecurityAuditReport(
    val permissionsAdded: List<String> = emptyList(),
    val componentsAdded: List<String> = emptyList(),
    val nativeLibraryChanges: List<NativeLibraryChange> = emptyList(),
    val addedClasses: List<String> = emptyList(),
    val modifiedClasses: List<String> = emptyList(),
    val networkHosts: List<String> = emptyList(),
) {
    val addedClassPackages: List<String>
        get() = addedClasses.map { it.substringBeforeLast('.', "") }.distinct().sorted()

    fun toJson(): String {
        fun array(items: List<String>) = items.joinToString(",", "[", "]", transform = ::jsonString)
        val libraries = nativeLibraryChanges.joinToString(",", "[", "]") {
            "{\"path\":${jsonString(it.path)},\"change\":${jsonString(it.change)},\"sha256\":${jsonString(it.sha256)}}"
        }
        return "{\"permissionsAdded\":${array(permissionsAdded)}," +
            "\"componentsAdded\":${array(componentsAdded)}," +
            "\"nativeLibraryChanges\":$libraries," +
            "\"addedClassCount\":${addedClasses.size}," +
            "\"addedClassPackages\":${array(addedClassPackages)}," +
            "\"addedClasses\":${array(addedClasses)}," +
            "\"modifiedClasses\":${array(modifiedClasses)}," +
            "\"networkHosts\":${array(networkHosts)}}"
    }

    /** Short text form for the CLI. */
    fun summaryLines(): List<String> {
        fun list(items: List<String>) = items.joinToString(", ").ifEmpty { "(none)" }
        return listOf(
            "New permissions  : ${list(permissionsAdded)}",
            "New components   : ${list(componentsAdded)}",
            "Native libraries : ${list(nativeLibraryChanges.map { "${it.change} ${it.path}" })}",
            "New classes      : ${addedClasses.size} in ${list(addedClassPackages)}",
            "Changed classes  : ${modifiedClasses.size}",
            "Network hosts    : ${list(networkHosts)}",
        )
    }

    internal companion object {
        fun fromJson(obj: JsonValue.Obj): SecurityAuditReport {
            fun items(source: JsonValue.Obj, field: String) = (source.entries[field] as? JsonValue.Arr)?.items
                ?: throw IllegalArgumentException("Malformed Security Audit report: missing array '$field'")
            fun text(value: JsonValue?) = (value as? JsonValue.Str)?.value
                ?: throw IllegalArgumentException("Malformed Security Audit report: expected a string")
            fun strings(field: String) = items(obj, field).map(::text)
            val report = SecurityAuditReport(
                permissionsAdded = strings("permissionsAdded"),
                componentsAdded = strings("componentsAdded"),
                nativeLibraryChanges = items(obj, "nativeLibraryChanges").map {
                    val entry = it as? JsonValue.Obj
                        ?: throw IllegalArgumentException("Malformed Security Audit report: nativeLibraryChanges")
                    NativeLibraryChange(
                        text(entry.entries["path"]), text(entry.entries["change"]), text(entry.entries["sha256"]),
                    )
                },
                addedClasses = strings("addedClasses"),
                modifiedClasses = strings("modifiedClasses"),
                networkHosts = strings("networkHosts"),
            )
            require((obj.entries["addedClassCount"] as? JsonValue.Num)?.asInt() == report.addedClasses.size) {
                "Malformed Security Audit report: addedClassCount does not match addedClasses"
            }
            require(strings("addedClassPackages") == report.addedClassPackages) {
                "Malformed Security Audit report: addedClassPackages does not match addedClasses"
            }
            return report
        }
    }
}

/** JSON string literal with every control character escaped; audit data comes from untrusted files. */
fun jsonString(value: String): String = buildString(value.length + 2) {
    append('"')
    for (ch in value) {
        when {
            ch == '\\' -> append("\\\\")
            ch == '"' -> append("\\\"")
            ch == '\n' -> append("\\n")
            ch == '\r' -> append("\\r")
            ch == '\t' -> append("\\t")
            ch.code < 0x20 || ch.code in 0x7f..0x9f -> append("\\u%04x".format(ch.code))
            else -> append(ch)
        }
    }
    append('"')
}
