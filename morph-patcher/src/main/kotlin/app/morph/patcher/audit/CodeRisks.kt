package app.morph.patcher.audit

/** Classifies the symbols of new or changed code. */
internal object CodeRisks {
    private val DYNAMIC_LOADERS = setOf(
        "Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;",
        "Ldalvik/system/PathClassLoader;", "Ldalvik/system/BaseDexClassLoader;",
        "Ldalvik/system/DelegateLastClassLoader;", "Ldalvik/system/DexFile;", "Ljava/net/URLClassLoader;",
        "Ljava/security/SecureClassLoader;",
    )
    private val REFLECTIVE_CLASS_METHODS = setOf(
        "forName", "getMethod", "getMethods", "getDeclaredMethod", "getDeclaredMethods", "getField", "getFields",
        "getDeclaredField", "getDeclaredFields", "getConstructor", "getConstructors", "getDeclaredConstructor",
        "getDeclaredConstructors", "newInstance",
    )
    private val NETWORK_TYPES = setOf(
        "Ljava/net/Socket;", "Ljava/net/ServerSocket;", "Ljava/net/DatagramSocket;", "Ljava/net/MulticastSocket;",
        "Ljava/net/URL;", "Ljava/net/URLConnection;", "Ljava/net/HttpURLConnection;", "Ljava/net/InetAddress;",
        "Ljava/net/InetSocketAddress;", "Ljava/nio/channels/SocketChannel;",
        "Ljava/nio/channels/ServerSocketChannel;", "Ljava/nio/channels/DatagramChannel;",
    )

    private const val CLASS_LOADER = "Ljava/lang/ClassLoader;"

    private fun loadsClasses(member: String?) = member != null &&
        (member == "loadClass" || member == "findClass" || member == "findSystemClass" || member.startsWith("define"))

    /** Types among [superclasses] (type to its superclass) that inherit from any class loader. */
    fun classLoaderSubclasses(superclasses: Map<String, String?>): Set<String> = superclasses.keys.filterTo(HashSet()) {
        val seen = HashSet<String>()
        var type = superclasses[it]
        while (type != null && type != CLASS_LOADER && type !in DYNAMIC_LOADERS && seen.add(type)) {
            type = superclasses[type]
        }
        type == CLASS_LOADER || type in DYNAMIC_LOADERS
    }

    /** Capabilities no Capability Manifest can declare. */
    fun forbidden(symbol: CodeSymbol, loaderSubclasses: Set<String>): String? {
        val type = symbol.type
        val member = symbol.member
        return when {
            type in DYNAMIC_LOADERS -> "dynamic code loading"
            (type == CLASS_LOADER || type in loaderSubclasses) && loadsClasses(member) ->
                "dynamic code loading"
            type == "Ljava/lang/ProcessBuilder;" -> "process execution"
            type == "Ljava/lang/Runtime;" && member == "exec" -> "process execution"
            type == "Landroid/system/Os;" && member?.startsWith("exec") == true -> "process execution"
            (type == "Ljava/lang/Runtime;" || type == "Ljava/lang/System;") && member?.startsWith("load") == true ->
                "native library loading"
            type == "Ljava/lang/Class;" && member in REFLECTIVE_CLASS_METHODS -> "sensitive reflection"
            type.startsWith("Ljava/lang/reflect/") && member != null -> "sensitive reflection"
            type.startsWith("Ljava/lang/invoke/") || type == "invoke-custom" || type == "method-handle" ->
                "sensitive reflection"
            type == "Lsun/misc/Unsafe;" -> "sensitive reflection"
            else -> null
        }
    }

    /** Networking that is only acceptable when the Capability Manifest declares hosts. */
    fun isNetworkApi(symbol: CodeSymbol): Boolean = symbol.type in NETWORK_TYPES || symbol.type.startsWith("Ljavax/net/")

    fun describe(symbol: CodeSymbol): String {
        val name = symbol.type.removePrefix("L").removeSuffix(";").replace('/', '.')
        return if (symbol.member == null) name else "$name.${symbol.member}"
    }
}
