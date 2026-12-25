package app.morph.patcher

object PatcherEngine {
    /** Dibandingkan dengan `minPatcherEngineVersion` di Capability Manifest. */
    const val VERSION: String = "0.1.0"

    private val VERSION_FORMAT = Regex("""(\d{1,9})\.(\d{1,9})\.(\d{1,9})""")

    fun isVersion(text: String): Boolean = VERSION_FORMAT.matches(text)

    /** Benar bila engine ini minimal [minimum] (`major.minor.patch`). */
    fun satisfies(minimum: String): Boolean {
        fun parts(text: String) = requireNotNull(VERSION_FORMAT.matchEntire(text)) { "Invalid version '$text'" }
            .groupValues.drop(1).map(String::toInt)
        val difference = parts(VERSION).zip(parts(minimum)).firstOrNull { (mine, needed) -> mine != needed }
        return difference == null || difference.first > difference.second
    }
}
