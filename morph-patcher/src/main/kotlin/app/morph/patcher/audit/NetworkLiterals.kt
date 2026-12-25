package app.morph.patcher.audit

/**
 * Finds URLs, host names, and IP addresses in string literals. A literal that looks like a network
 * endpoint but cannot be parsed unambiguously gets a null host, which no declaration can allow.
 */
internal object NetworkLiterals {
    data class Endpoint(val literal: String, val host: String?)

    private val SCHEME = Regex("""(?i)([a-z][a-z0-9+.-]*)://""")

    /** Schemes that address something on the device, not on a network. */
    private val LOCAL_SCHEMES = setOf(
        "content", "file", "android.resource", "res", "asset", "jar", "data", "market", "intent", "android-app",
        "package",
    )
    private val AUTHORITY_END = charArrayOf('/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', '<', '>')
    private val HOST = Regex("""[A-Za-z0-9._-]+""")
    private val IPV4 = Regex("""(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])""")
    private val IPV6 = Regex("""\[?([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:%\w+)?]?(?::\d{1,5})?""")

    // Deliberately short: package names (`com.example.app`) and file names (`install.sh`) must not match.
    private const val TLDS = "com|net|org|io|co|info|biz|xyz|top|ru|cn|tk|cc|gg|ly|su|pw|onion|example|invalid|" +
        "de|uk|fr|jp|kr|br|ir|nl|eu|dev|site|online|club|shop|tech"
    private val BARE_DOMAIN = Regex("""(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9])?\.)+(?:$TLDS)\.?(?::\d{1,5})?(?:/\S*)?""")

    fun find(text: String): List<Endpoint> {
        val found = mutableListOf<Endpoint>()
        for (match in SCHEME.findAll(text)) {
            val scheme = match.groupValues[1].lowercase()
            if (scheme in LOCAL_SCHEMES) continue
            found += Endpoint(text, hostOf(text.substring(match.range.last + 1)))
        }
        if (found.isNotEmpty() || SCHEME.containsMatchIn(text)) return found + ipv4(text)
        val trimmed = text.trim()
        val candidate = trimmed.removePrefix("//")
        if (BARE_DOMAIN.matches(candidate)) return listOf(Endpoint(text, hostOf(candidate)))
        val ipv6 = IPV6.matchEntire(trimmed)?.groupValues?.get(1)
        if (ipv6 != null && ipv6.any { it != ':' } && ("::" in ipv6 || ipv6.count { it == ':' } == 7)) {
            return listOf(Endpoint(text, ipv6.lowercase()))
        }
        return ipv4(text)
    }

    /** Normalises a Capability Manifest entry (`host`, `host:port`, or URL) the same way as a literal. */
    fun declaredHost(entry: String): String? {
        val trimmed = entry.trim()
        val scheme = SCHEME.find(trimmed)
        if (scheme != null) return hostOf(trimmed.substring(scheme.range.last + 1))
        return if (trimmed.count { it == ':' } > 1 && !trimmed.startsWith("[")) trimmed.lowercase() else hostOf(trimmed)
    }

    private fun ipv4(text: String): List<Endpoint> = IPV4.findAll(text).map { Endpoint(text, it.value) }.toList()

    private fun hostOf(rest: String): String? {
        val end = rest.indexOfAny(AUTHORITY_END)
        val authority = if (end < 0) rest else rest.substring(0, end)
        // Backslashes, escapes, and format placeholders are read differently by different URL parsers.
        if (authority.any { it == '\\' || it == '%' || it == '$' || it == '{' || it.code > 0x7e }) return null
        val hostPort = authority.substringAfterLast('@')
        val host = if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            hostPort.substring(1, close).takeIf { inner -> inner.all { it in "0123456789abcdefABCDEF:." } }
        } else {
            val port = hostPort.substringAfter(':', "")
            if (port.any { !it.isDigit() }) return null
            hostPort.substringBefore(':').takeIf(HOST::matches)
        }
        return host?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() }
    }
}
