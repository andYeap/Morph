package app.morph.patcher.bundle

/*
 * Satu-satunya encoder JSON di kode Kotlin. Nilainya berasal dari file tidak tepercaya, jadi semua
 * karakter kontrol di-escape.
 */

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

fun jsonStringOrNull(value: String?): String = value?.let(::jsonString) ?: "null"

fun jsonStringArray(values: List<String>): String = values.joinToString(",", "[", "]", transform = ::jsonString)
