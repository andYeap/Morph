package app.morph.patcher.sandbox

import app.morph.patcher.api.PatchExecutionContext
import app.morph.patcher.fixtures.classBytes
import fixture.patches.DexlibFileAccessPatch
import fixture.patches.EngineInternalsPatch
import fixture.patches.FileWritePatch
import fixture.patches.FixturePatch
import fixture.patches.LoadLibraryPatch
import fixture.patches.LoadLibraryReferencePatch
import fixture.patches.LoadPatch
import fixture.patches.MARKER
import fixture.patches.NoopPatch
import fixture.patches.ProcessBuilderPatch
import fixture.patches.ReflectionPatch
import fixture.patches.RuntimeExecPatch
import fixture.patches.SocketPatch
import fixture.patches.SslPatch
import fixture.patches.SwallowingPatch
import fixture.patches.UnlockPremiumPatch
import fixture.patches.UrlClassLoaderPatch
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Handle
import org.objectweb.asm.Opcodes
import java.io.File
import java.lang.reflect.Proxy
import kotlin.reflect.KClass
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** Proves each sandbox layer on its own with real compiler output. */
class PatchSandboxLayersTest {
    class Case(val patch: KClass<*>, val blockedClass: String) {
        override fun toString() = "${patch.simpleName} -> $blockedClass"
    }

    companion object {
        @JvmStatic
        fun maliciousPatches() = listOf(
            Case(SocketPatch::class, "java.net.Socket"),
            Case(SslPatch::class, "javax.net.ssl.SSLSocketFactory"),
            Case(RuntimeExecPatch::class, "java.lang.Runtime"),
            Case(ProcessBuilderPatch::class, "java.lang.ProcessBuilder"),
            Case(LoadLibraryPatch::class, "java.lang.System"),
            Case(LoadLibraryReferencePatch::class, "java.lang.System"),
            Case(LoadPatch::class, "java.lang.System"),
            Case(UrlClassLoaderPatch::class, "java.net.URLClassLoader"),
            Case(FileWritePatch::class, "java.io.File"),
            Case(DexlibFileAccessPatch::class, "com.android.tools.smali.dexlib2.DexFileFactory"),
            Case(ReflectionPatch::class, "java.lang.Class"),
            Case(EngineInternalsPatch::class, "app.morph.nativecore.NativeCore"),
        )
    }

    private val inertContext = Proxy.newProxyInstance(
        javaClass.classLoader, arrayOf(PatchExecutionContext::class.java),
    ) { _, _, _ -> null } as PatchExecutionContext

    private fun bundleOf(patch: KClass<*>) = classBytes(patch, FixturePatch::class)

    /** Same loader with the first layer disabled. */
    private fun runtimeOnly(classes: Map<String, ByteArray>) = RestrictedPatchClassLoader(classes) { _, _, _ -> }

    @ParameterizedTest
    @MethodSource("maliciousPatches")
    fun `pre-load scan rejects the bundle before any class is defined`(case: Case) {
        val error = assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(bundleOf(case.patch)) }
        assertContains(error.message!!, "pre-load scan")
        assertContains(error.message!!, case.blockedClass)
    }

    @ParameterizedTest
    @MethodSource("maliciousPatches")
    fun `runtime resolution blocks the same Patch when the pre-load scan is bypassed`(case: Case) {
        File(MARKER).delete()
        val loader = runtimeOnly(bundleOf(case.patch))
        val patch = loader.discoverPatches().single()
        // The JVM may wrap the violation, for example in ExceptionInInitializerError.
        assertThrows<Throwable> { patch.apply(inertContext) }
        val error = assertThrows<PatchSandboxViolationException> { loader.throwIfViolated() }
        assertContains(error.message!!, "Blocked runtime class resolution")
        assertContains(error.message!!, case.blockedClass)
        assertFalse(File(MARKER).exists())
    }

    @Test
    fun `runtime violation stays recorded when the Patch swallows the exception`() {
        val loader = runtimeOnly(bundleOf(SwallowingPatch::class))
        loader.discoverPatches().single().apply(inertContext)
        val error = assertThrows<PatchSandboxViolationException> { loader.throwIfViolated() }
        assertContains(error.message!!, "java.lang.Runtime")
    }

    @Test
    fun `benign kotlinc output with lambdas and string templates loads and runs`() {
        val loader = RestrictedPatchClassLoader(
            classBytes(UnlockPremiumPatch::class, NoopPatch::class, FixturePatch::class)
        )
        val patches = loader.discoverPatches()
        assertEquals(setOf("unlock-premium", "noop"), patches.map { it.id }.toSet())
        assertEquals(loader, patches.first().javaClass.classLoader)
        patches.single { it.id == "noop" }.apply(inertContext)
        loader.throwIfViolated()
    }

    private fun generate(name: String, body: ClassWriter.() -> Unit): Map<String, ByteArray> {
        val writer = ClassWriter(ClassWriter.COMPUTE_MAXS)
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name.replace('.', '/'), null, "java/lang/Object", null)
        writer.body()
        writer.visitEnd()
        return mapOf(name to writer.toByteArray())
    }

    @Test
    fun `pre-load scan rejects native methods, method handles, custom bootstraps, host namespaces, and renamed entries`() {
        val nativeMethod = generate("evil.Native") {
            visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_NATIVE, "boom", "()V", null, null).visitEnd()
        }
        assertContains(assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(nativeMethod) }.message!!, "native method")

        val customBootstrap = generate("evil.Bootstrap") {
            visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "run", "()V", null, null).apply {
                visitCode()
                visitInvokeDynamicInsn(
                    "x", "()V",
                    Handle(
                        Opcodes.H_INVOKESTATIC, "evil/Bootstrap", "bsm",
                        "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
                        false,
                    ),
                )
                visitInsn(Opcodes.RETURN)
                visitMaxs(0, 0)
                visitEnd()
            }
        }
        assertContains(assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(customBootstrap) }.message!!, "bootstrap")

        val methodHandle = generate("evil.MethodHandleUser") {
            visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "run", "()V", null, null).apply {
                visitCode()
                visitLdcInsn(Handle(Opcodes.H_INVOKESTATIC, "java/lang/System", "load", "(Ljava/lang/String;)V", false))
                visitInsn(Opcodes.POP)
                visitInsn(Opcodes.RETURN)
                visitMaxs(0, 0)
                visitEnd()
            }
        }
        assertContains(assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(methodHandle) }.message!!, "java.lang.System.load")

        val shadowsSdk = generate("app.morph.patcher.api.MorphPatch") {}
        assertContains(assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(shadowsSdk) }.message!!, "reserved")

        val renamed = mapOf("innocent.Name" to generate("evil.Real") {}.values.single())
        assertContains(assertThrows<PatchSandboxViolationException> { RestrictedPatchClassLoader(renamed) }.message!!, "evil.Real")
    }
}
