package app.morph.patcher.sandbox

import app.morph.patcher.api.MorphPatch
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Modifier

class PatchSandboxViolationException(message: String) : SecurityException(message)

/**
 * Isolated classloader for Patch bytecode inside a `.mrp` Patch Bundle.
 *
 * Two independent layers enforce [PatchSandboxPolicy]:
 * 1. Every bundle class passes [PatchBytecodeScanner] before the first class is defined.
 * 2. Every class the JVM resolves on behalf of Patch code goes through [loadClass], which has no
 *    parent to fall back to and refuses anything outside the allowlist.
 */
class RestrictedPatchClassLoader internal constructor(
    private val bundleClasses: Map<String, ByteArray>,
    private val preloadScan: (className: String, bytecode: ByteArray, bundleClassNames: Set<String>) -> Unit,
) : ClassLoader(null) {

    constructor(bundleClasses: Map<String, ByteArray>) : this(bundleClasses, PatchBytecodeScanner::scan)

    private val hostClassLoader: ClassLoader = MorphPatch::class.java.classLoader
    private val blockedResolutions = LinkedHashSet<String>()

    init {
        for ((className, bytecode) in bundleClasses) {
            preloadScan(className, bytecode, bundleClasses.keys)
        }
    }

    /** Instantiates every concrete [MorphPatch] implementation found inside the bundle. */
    fun discoverPatches(): List<MorphPatch> {
        val patches = bundleClasses.keys.sorted()
            .map { loadClass(it, true) }
            .filter {
                MorphPatch::class.java.isAssignableFrom(it) && !it.isInterface && !Modifier.isAbstract(it.modifiers)
            }
            .map(::instantiate)
        throwIfViolated()
        return patches
    }

    /**
     * Fails when any resolution was blocked so far. Patch code can catch the exception thrown at
     * the resolution site, so callers must check this again after running a Patch.
     */
    fun throwIfViolated() {
        val blocked = synchronized(blockedResolutions) { blockedResolutions.toList() }
        if (blocked.isNotEmpty()) {
            throw PatchSandboxViolationException(blockedMessage(blocked.joinToString("', '")))
        }
    }

    private fun instantiate(patchClass: Class<*>): MorphPatch {
        val constructor = try {
            patchClass.getConstructor()
        } catch (e: NoSuchMethodException) {
            throw IllegalArgumentException(
                "Patch class '${patchClass.name}' must declare a public no-arg constructor", e,
            )
        }
        return try {
            constructor.newInstance() as MorphPatch
        } catch (e: InvocationTargetException) {
            throwIfViolated()
            throw IllegalArgumentException("Patch class '${patchClass.name}' failed to initialize", e.cause)
        } catch (e: LinkageError) {
            throwIfViolated()
            throw IllegalArgumentException("Patch class '${patchClass.name}' failed to initialize", e)
        }
    }

    override fun loadClass(name: String, resolve: Boolean): Class<*> =
        synchronized(getClassLoadingLock(name)) {
            val bundleBytes = bundleClasses[name]
            val loaded = findLoadedClass(name) ?: when {
                bundleBytes != null -> defineClass(name, bundleBytes, 0, bundleBytes.size)
                PatchSandboxPolicy.isRuntimeResolutionAllowed(name) -> hostClassLoader.loadClass(name)
                else -> {
                    synchronized(blockedResolutions) { blockedResolutions += name }
                    throw PatchSandboxViolationException(blockedMessage(name))
                }
            }
            if (resolve) resolveClass(loaded)
            loaded
        }

    private fun blockedMessage(names: String) =
        "Blocked runtime class resolution in RestrictedPatchClassLoader: '$names'"
}
