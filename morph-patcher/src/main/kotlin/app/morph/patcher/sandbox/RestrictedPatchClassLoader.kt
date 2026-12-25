package app.morph.patcher.sandbox

import app.morph.patcher.api.MorphPatch
import org.objectweb.asm.AnnotationVisitor
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.Handle
import org.objectweb.asm.Label
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import java.lang.reflect.Modifier

class PatchSandboxViolationException(message: String) : SecurityException(message)

/**
 * Static pre-load bytecode & constant-pool scanner for `.class` entries inside a `.mrp`
 * Patch Bundle. Blocks forbidden networking, process execution, native library loading,
 * dynamic classloader, and arbitrary filesystem references before any class is defined on the JVM.
 */
object PatchBytecodeScanner {
    private val FORBIDDEN_INTERNAL_PREFIXES = listOf(
        "java/net/",
        "javax/net/",
        "dalvik/system/",
        "java/nio/file/",
        "java/nio/channels/",
        "java/lang/reflect/",
        "java/lang/invoke/",
        "kotlin/io/",
        "kotlin/system/",
    )

    private val FORBIDDEN_INTERNAL_CLASSES = setOf(
        "java/lang/ProcessBuilder",
        "java/lang/Process",
        "java/lang/Runtime",
        "java/lang/ClassLoader",
        "java/security/SecureClassLoader",
        "java/io/File",
        "java/io/FileInputStream",
        "java/io/FileOutputStream",
        "java/io/RandomAccessFile",
        "java/io/FileWriter",
        "java/io/FileReader",
    )

    private val FORBIDDEN_METHOD_CALLS: Map<String, Set<String>> = mapOf(
        "java/lang/System" to setOf(
            "load",
            "loadLibrary",
            "exit",
            "gc",
            "getenv",
            "getProperties",
            "setProperty",
            "setProperties",
            "setSecurityManager",
            "console",
        ),
        "java/lang/Runtime" to setOf(
            "exec",
            "load",
            "loadLibrary",
            "getRuntime",
            "halt",
            "exit",
        ),
        "java/lang/Class" to setOf(
            "forName",
            "getClassLoader",
            "getDeclaredMethod",
            "getMethod",
            "getDeclaredField",
            "getField",
            "getDeclaredConstructor",
            "getConstructor",
        ),
    )

    private val FORBIDDEN_STRING_PREFIXES = listOf(
        "java.net.",
        "javax.net.",
        "java.lang.ProcessBuilder",
        "java.lang.Runtime",
        "dalvik.system.DexClassLoader",
        "dalvik.system.InMemoryDexClassLoader",
        "dalvik.system.PathClassLoader",
        "java.net.URLClassLoader",
    )

    fun scan(className: String, bytecode: ByteArray) {
        val reader = try {
            ClassReader(bytecode)
        } catch (e: Exception) {
            throw PatchSandboxViolationException(
                "Malformed .class bytecode for '$className': ${e.message}"
            )
        }

        val violations = mutableListOf<String>()

        fun checkInternalName(internalName: String?, site: String) {
            if (internalName.isNullOrBlank()) return
            val normalized = internalName.trimStart('[').let { s ->
                if (s.startsWith("L") && s.endsWith(";")) s.substring(1, s.length - 1) else s
            }
            if (normalized in FORBIDDEN_INTERNAL_CLASSES ||
                FORBIDDEN_INTERNAL_PREFIXES.any { normalized.startsWith(it) }
            ) {
                violations += "Forbidden type reference '$normalized' at $site in $className"
            }
        }

        fun checkType(type: Type?, site: String) {
            if (type == null) return
            when (type.sort) {
                Type.OBJECT -> checkInternalName(type.internalName, site)
                Type.ARRAY -> checkType(type.elementType, site)
                Type.METHOD -> {
                    checkType(type.returnType, site)
                    type.argumentTypes.forEach { checkType(it, site) }
                }
            }
        }

        fun checkDescriptor(descriptor: String?, site: String) {
            if (descriptor.isNullOrBlank()) return
            try {
                checkType(Type.getType(descriptor), site)
            } catch (_: Exception) {
                // ignore non-type signatures
            }
        }

        val visitor = object : ClassVisitor(Opcodes.ASM9) {
            override fun visit(
                version: Int,
                access: Int,
                name: String?,
                signature: String?,
                superName: String?,
                interfaces: Array<out String>?,
            ) {
                checkInternalName(superName, "extends")
                interfaces?.forEach { checkInternalName(it, "implements") }
            }

            override fun visitField(
                access: Int,
                name: String?,
                descriptor: String?,
                signature: String?,
                value: Any?,
            ): FieldVisitor? {
                checkDescriptor(descriptor, "field:$name")
                return null
            }

            override fun visitAnnotation(descriptor: String?, visible: Boolean): AnnotationVisitor? {
                checkDescriptor(descriptor, "class-annotation")
                return null
            }

            override fun visitMethod(
                access: Int,
                methodName: String?,
                descriptor: String?,
                signature: String?,
                exceptions: Array<out String>?,
            ): MethodVisitor {
                val site = "method:${methodName ?: "<unknown>"}"
                checkDescriptor(descriptor, site)
                exceptions?.forEach { checkInternalName(it, "$site:throws") }

                return object : MethodVisitor(Opcodes.ASM9) {
                    override fun visitTypeInsn(opcode: Int, type: String?) {
                        checkInternalName(type, "$site:typeInsn")
                    }

                    override fun visitFieldInsn(opcode: Int, owner: String?, name: String?, desc: String?) {
                        checkInternalName(owner, "$site:fieldOwner")
                        checkDescriptor(desc, "$site:fieldDesc")
                    }

                    override fun visitMethodInsn(
                        opcode: Int,
                        owner: String?,
                        name: String?,
                        desc: String?,
                        isInterface: Boolean,
                    ) {
                        checkInternalName(owner, "$site:invoke")
                        checkDescriptor(desc, "$site:invokeDesc")
                        if (owner != null && name != null) {
                            val blockedMethods = FORBIDDEN_METHOD_CALLS[owner]
                            if (blockedMethods != null && name in blockedMethods) {
                                violations += "Forbidden method invocation '$owner.$name' at $site in $className"
                            }
                        }
                    }

                    override fun visitInvokeDynamicInsn(
                        name: String?,
                        desc: String?,
                        bootstrapMethodHandle: Handle?,
                        vararg bootstrapMethodArguments: Any?,
                    ) {
                        checkDescriptor(desc, "$site:indy")
                        if (bootstrapMethodHandle != null) {
                            checkInternalName(bootstrapMethodHandle.owner, "$site:indyBsm")
                            checkDescriptor(bootstrapMethodHandle.desc, "$site:indyBsmDesc")
                        }
                        for (arg in bootstrapMethodArguments) {
                            when (arg) {
                                is Type -> checkType(arg, "$site:indyArg")
                                is Handle -> {
                                    checkInternalName(arg.owner, "$site:indyHandle")
                                    checkDescriptor(arg.desc, "$site:indyHandleDesc")
                                }
                            }
                        }
                    }

                    override fun visitLdcInsn(value: Any?) {
                        when (value) {
                            is Type -> checkType(value, "$site:ldcType")
                            is Handle -> {
                                checkInternalName(value.owner, "$site:ldcHandle")
                                checkDescriptor(value.desc, "$site:ldcHandleDesc")
                            }
                            is String -> {
                                if (FORBIDDEN_STRING_PREFIXES.any { value.startsWith(it) }) {
                                    violations += "Forbidden reflective class literal '$value' at $site in $className"
                                }
                            }
                        }
                    }

                    override fun visitMultiANewArrayInsn(descriptor: String?, numDimensions: Int) {
                        checkDescriptor(descriptor, "$site:multiANewArray")
                    }

                    override fun visitTryCatchBlock(start: Label?, end: Label?, handler: Label?, type: String?) {
                        checkInternalName(type, "$site:catch")
                    }
                }
            }
        }

        reader.accept(visitor, ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)

        if (violations.isNotEmpty()) {
            throw PatchSandboxViolationException(
                "Patch bytecode rejected by RestrictedPatchClassLoader pre-load scan: " +
                    violations.joinToString("; ")
            )
        }
    }
}

/**
 * Isolated classloader for Patch bytecode inside a `.mrp` Patch Bundle.
 *
 * Enforces two layers of defense:
 * 1. Pre-load static bytecode & constant-pool scan via [PatchBytecodeScanner] before `defineClass`.
 * 2. Strict runtime class-resolution allowlist limited to `app.morph.patcher.api.*`, dexlib2 AST
 *    types, safe JDK/Kotlin primitives, and classes bundled inside the `.mrp` itself.
 */
class RestrictedPatchClassLoader(
    private val bundleClasses: Map<String, ByteArray>,
    private val hostClassLoader: ClassLoader = MorphPatch::class.java.classLoader,
) : ClassLoader(null) {

    private val scannedClasses = mutableSetOf<String>()

    companion object {
        private val ALLOWED_PACKAGE_PREFIXES = listOf(
            "app.morph.patcher.api.",
            "com.android.tools.smali.dexlib2.",
            "java.lang.annotation.",
            "java.util.regex.",
            "kotlin.collections.",
            "kotlin.comparisons.",
            "kotlin.jvm.",
            "kotlin.ranges.",
            "kotlin.sequences.",
            "kotlin.text.",
        )

        private val BLOCKED_PREFIXES = listOf(
            "java.net.",
            "javax.net.",
            "dalvik.system.",
            "java.nio.file.",
            "java.nio.channels.",
            "java.lang.reflect.",
            "java.lang.invoke.",
            "kotlin.io.",
            "kotlin.system.",
        )

        private val ALLOWED_EXACT_CLASSES = setOf(
            "java.lang.Object",
            "java.lang.String",
            "java.lang.StringBuilder",
            "java.lang.StringBuffer",
            "java.lang.CharSequence",
            "java.lang.Comparable",
            "java.lang.Iterable",
            "java.lang.Number",
            "java.lang.Boolean",
            "java.lang.Byte",
            "java.lang.Short",
            "java.lang.Integer",
            "java.lang.Long",
            "java.lang.Float",
            "java.lang.Double",
            "java.lang.Character",
            "java.lang.Void",
            "java.lang.Enum",
            "java.lang.Math",
            "java.lang.StrictMath",
            "java.lang.Throwable",
            "java.lang.Exception",
            "java.lang.RuntimeException",
            "java.lang.Error",
            "java.lang.IllegalArgumentException",
            "java.lang.IllegalStateException",
            "java.lang.UnsupportedOperationException",
            "java.lang.NullPointerException",
            "java.lang.IndexOutOfBoundsException",
            "java.lang.NoSuchElementException",
            "java.lang.AssertionError",
            "java.lang.Deprecated",
            "java.lang.Override",
            "java.lang.SuppressWarnings",
            "java.util.List",
            "java.util.ArrayList",
            "java.util.LinkedList",
            "java.util.Set",
            "java.util.HashSet",
            "java.util.LinkedHashSet",
            "java.util.Map",
            "java.util.HashMap",
            "java.util.LinkedHashMap",
            "java.util.Collection",
            "java.util.Collections",
            "java.util.Arrays",
            "java.util.Objects",
            "java.util.Iterator",
            "java.util.ListIterator",
            "java.util.Comparator",
            "java.util.Optional",
            "java.util.NoSuchElementException",
            "java.util.Locale",
            "kotlin.Unit",
            "kotlin.Pair",
            "kotlin.Triple",
            "kotlin.Metadata",
            "kotlin.Function",
            "kotlin.Result",
        )

        fun isAllowedHostClass(name: String): Boolean {
            if (BLOCKED_PREFIXES.any { name.startsWith(it) }) return false
            if (name in ALLOWED_EXACT_CLASSES) return true
            if (ALLOWED_PACKAGE_PREFIXES.any { name.startsWith(it) }) return true
            if (name.startsWith("kotlin.jvm.functions.Function")) return true
            return false
        }
    }

    /**
     * Scans every `.class` entry in the bundle up-front before loading any class, then instantiates
     * all concrete [MorphPatch] implementations found inside the bundle.
     */
    fun discoverPatches(): List<MorphPatch> {
        for ((className, bytes) in bundleClasses) {
            ensureScanned(className, bytes)
        }

        val patches = mutableListOf<MorphPatch>()
        for (className in bundleClasses.keys.sorted()) {
            val clazz = loadClass(className, true)
            if (MorphPatch::class.java.isAssignableFrom(clazz) &&
                !clazz.isInterface &&
                !Modifier.isAbstract(clazz.modifiers)
            ) {
                val ctor = try {
                    clazz.getDeclaredConstructor()
                } catch (e: NoSuchMethodException) {
                    throw IllegalArgumentException(
                        "Patch class '$className' must declare a public no-arg constructor",
                        e,
                    )
                }
                patches += ctor.newInstance() as MorphPatch
            }
        }
        return patches
    }

    override fun loadClass(name: String, resolve: Boolean): Class<*> {
        synchronized(getClassLoadingLock(name)) {
            val loaded = findLoadedClass(name)
            if (loaded != null) {
                if (resolve) resolveClass(loaded)
                return loaded
            }

            val bundleBytes = bundleClasses[name]
            if (bundleBytes != null) {
                ensureScanned(name, bundleBytes)
                val defined = defineClass(name, bundleBytes, 0, bundleBytes.size)
                if (resolve) resolveClass(defined)
                return defined
            }

            if (isAllowedHostClass(name)) {
                val hostClass = hostClassLoader.loadClass(name)
                if (resolve) resolveClass(hostClass)
                return hostClass
            }

            throw PatchSandboxViolationException(
                "Blocked runtime class resolution in RestrictedPatchClassLoader: '$name'"
            )
        }
    }

    private fun ensureScanned(className: String, bytes: ByteArray) {
        if (scannedClasses.add(className)) {
            PatchBytecodeScanner.scan(className, bytes)
        }
    }
}
