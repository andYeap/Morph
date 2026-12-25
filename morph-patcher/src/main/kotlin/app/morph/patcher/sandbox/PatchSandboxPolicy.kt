package app.morph.patcher.sandbox

/**
 * Single allowlist shared by the pre-load scan ([PatchBytecodeScanner]) and the runtime class
 * resolution of [RestrictedPatchClassLoader]. Everything that is not listed is denied.
 *
 * Names use the binary form with dots (`java.util.Map$Entry`).
 */
internal object PatchSandboxPolicy {
    /** Namespaces owned by the host. A Patch Bundle may not define classes inside them. */
    private val RESERVED_PREFIXES = listOf(
        "java.", "javax.", "jdk.", "sun.", "android.", "dalvik.", "kotlin.", "kotlinx.",
        "app.morph.", "com.android.", "com.google.common.",
    )

    private val ALLOWED_PREFIXES = listOf(
        "app.morph.patcher.api.",
        // Only the in-memory dexlib2 model. `DexFileFactory`, `writer.*`, and `dexbacked.*` can
        // read or write arbitrary files, so they stay outside the sandbox.
        "com.android.tools.smali.dexlib2.base.",
        "com.android.tools.smali.dexlib2.builder.",
        "com.android.tools.smali.dexlib2.iface.",
        "com.android.tools.smali.dexlib2.immutable.",
        "com.google.common.collect.Immutable",
        "java.lang.annotation.",
        "java.util.function.",
        "java.util.regex.",
        "java.util.stream.",
        "kotlin.collections.",
        "kotlin.comparisons.",
        "kotlin.enums.",
        "kotlin.jvm.functions.",
        "kotlin.jvm.internal.",
        "kotlin.ranges.",
        "kotlin.sequences.",
        "kotlin.text.",
    )

    private val ALLOWED_CLASSES: Set<String> = buildSet {
        for (name in listOf(
            "AccessFlags", "AnnotationVisibility", "Format", "HiddenApiRestriction",
            "MethodHandleType", "Opcode", "Opcodes", "ReferenceType", "ValueType",
        )) add("com.android.tools.smali.dexlib2.$name")

        for (name in listOf(
            "Object", "String", "StringBuilder", "StringBuffer", "CharSequence", "Comparable",
            "Iterable", "Cloneable", "Runnable", "Number", "Boolean", "Byte", "Short", "Integer",
            "Long", "Float", "Double", "Character", "Void", "Enum", "Math", "StrictMath",
            "Throwable", "Exception", "RuntimeException", "Error", "AssertionError",
            "ArithmeticException", "ArrayIndexOutOfBoundsException", "ClassCastException",
            "IllegalArgumentException", "IllegalStateException", "IndexOutOfBoundsException",
            "NullPointerException", "NumberFormatException", "UnsupportedOperationException",
            "Deprecated", "FunctionalInterface", "Override", "SafeVarargs", "SuppressWarnings",
        )) add("java.lang.$name")

        for (name in listOf(
            "AbstractCollection", "AbstractList", "AbstractMap", "AbstractSet", "ArrayDeque",
            "ArrayList", "Arrays", "BitSet", "Collection", "Collections", "Comparator", "Deque",
            "HashMap", "HashSet", "Iterator", "LinkedHashMap", "LinkedHashSet", "LinkedList",
            "List", "ListIterator", "Locale", "Map", "NoSuchElementException", "Objects",
            "Optional", "Queue", "Set", "SortedMap", "SortedSet", "StringJoiner", "TreeMap",
            "TreeSet",
        )) add("java.util.$name")

        for (name in listOf(
            "Function", "KotlinNothingValueException", "Lazy", "LazyKt", "Metadata",
            "NoWhenBranchMatchedException", "Pair", "Result", "ResultKt", "Triple", "TuplesKt",
            "UninitializedPropertyAccessException", "Unit",
        )) add("kotlin.$name")

        add("java.io.Serializable") // marker interface of serializable lambdas
    }

    /** `invokedynamic` factories emitted by javac and kotlinc for lambdas and string templates. */
    val SAFE_BOOTSTRAP_CLASSES = setOf(
        "java.lang.invoke.LambdaMetafactory",
        "java.lang.invoke.StringConcatFactory",
    )

    /**
     * Types the JVM must resolve to link [SAFE_BOOTSTRAP_CLASSES]. The runtime layer has to admit
     * them, so the pre-load scan rejects every member access on them.
     */
    private val BOOTSTRAP_LINKAGE_CLASSES = SAFE_BOOTSTRAP_CLASSES + setOf(
        "java.lang.invoke.CallSite",
        "java.lang.invoke.MethodHandle",
        "java.lang.invoke.MethodHandles\$Lookup",
        "java.lang.invoke.MethodType",
    )

    /** May appear in descriptors and class constants, but never as the owner of a member access. */
    private val MENTION_ONLY_CLASSES = BOOTSTRAP_LINKAGE_CLASSES + setOf(
        "java.lang.Class",
        "java.lang.invoke.MethodHandles", // InnerClasses attribute of every lambda-using class
    )

    fun isReserved(className: String): Boolean = RESERVED_PREFIXES.any(className::startsWith)

    fun isMemberAccessAllowed(className: String): Boolean =
        ALLOWED_PREFIXES.any(className::startsWith) || className.substringBefore('$') in ALLOWED_CLASSES

    fun isMentionAllowed(className: String): Boolean =
        isMemberAccessAllowed(className) || className in MENTION_ONLY_CLASSES

    fun isRuntimeResolutionAllowed(className: String): Boolean =
        isMemberAccessAllowed(className) || className in BOOTSTRAP_LINKAGE_CLASSES
}
