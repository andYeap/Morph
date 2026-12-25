package app.morph.patcher.sandbox

import app.morph.patcher.api.MorphPatch
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RestrictedPatchClassLoaderTest {

    private fun generatePatchClassBytes(
        internalName: String,
        patchId: String = "test-patch",
        applyBody: (org.objectweb.asm.MethodVisitor) -> Unit,
    ): ByteArray {
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cw.visit(
            Opcodes.V17,
            Opcodes.ACC_PUBLIC or Opcodes.ACC_FINAL,
            internalName,
            null,
            "java/lang/Object",
            arrayOf("app/morph/patcher/api/MorphPatch"),
        )

        // Default constructor
        val init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null)
        init.visitCode()
        init.visitVarInsn(Opcodes.ALOAD, 0)
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        init.visitInsn(Opcodes.RETURN)
        init.visitMaxs(1, 1)
        init.visitEnd()

        // getId()
        val getId = cw.visitMethod(Opcodes.ACC_PUBLIC, "getId", "()Ljava/lang/String;", null, null)
        getId.visitCode()
        getId.visitLdcInsn(patchId)
        getId.visitInsn(Opcodes.ARETURN)
        getId.visitMaxs(1, 1)
        getId.visitEnd()

        // getName()
        val getName = cw.visitMethod(Opcodes.ACC_PUBLIC, "getName", "()Ljava/lang/String;", null, null)
        getName.visitCode()
        getName.visitLdcInsn("Test Patch")
        getName.visitInsn(Opcodes.ARETURN)
        getName.visitMaxs(1, 1)
        getName.visitEnd()

        // getDescription()
        val getDesc = cw.visitMethod(Opcodes.ACC_PUBLIC, "getDescription", "()Ljava/lang/String;", null, null)
        getDesc.visitCode()
        getDesc.visitLdcInsn("Safe test patch")
        getDesc.visitInsn(Opcodes.ARETURN)
        getDesc.visitMaxs(1, 1)
        getDesc.visitEnd()

        // getTargetPackages()
        val getPkgs = cw.visitMethod(Opcodes.ACC_PUBLIC, "getTargetPackages", "()Ljava/util/Set;", null, null)
        getPkgs.visitCode()
        getPkgs.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/Collections", "emptySet", "()Ljava/util/Set;", false)
        getPkgs.visitInsn(Opcodes.ARETURN)
        getPkgs.visitMaxs(1, 1)
        getPkgs.visitEnd()

        // apply(PatchExecutionContext)
        val apply = cw.visitMethod(
            Opcodes.ACC_PUBLIC,
            "apply",
            "(Lapp/morph/patcher/api/PatchExecutionContext;)V",
            null,
            null,
        )
        apply.visitCode()
        applyBody(apply)
        apply.visitInsn(Opcodes.RETURN)
        apply.visitMaxs(4, 4)
        apply.visitEnd()

        cw.visitEnd()
        return cw.toByteArray()
    }

    @Test
    fun loads_valid_patch_implementing_sdk_api_and_safe_jdk_types() {
        val bytes = generatePatchClassBytes("com/example/patches/SafePatch", patchId = "safe-1") { mv ->
            mv.visitVarInsn(Opcodes.ALOAD, 1)
            mv.visitLdcInsn("hello from sandbox")
            mv.visitMethodInsn(
                Opcodes.INVOKEINTERFACE,
                "app/morph/patcher/api/PatchExecutionContext",
                "log",
                "(Ljava/lang/String;)V",
                true,
            )
        }

        val loader = RestrictedPatchClassLoader(mapOf("com.example.patches.SafePatch" to bytes))
        val patches = loader.discoverPatches()
        assertEquals(1, patches.size)
        assertEquals("safe-1", patches[0].id)
        assertTrue(patches[0] is MorphPatch)
    }

    @Test
    fun blocks_java_net_socket_and_javax_net_in_preload_scan() {
        val socketPatch = generatePatchClassBytes("com/evil/SocketPatch") { mv ->
            mv.visitTypeInsn(Opcodes.NEW, "java/net/Socket")
            mv.visitInsn(Opcodes.DUP)
            mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/net/Socket", "<init>", "()V", false)
            mv.visitInsn(Opcodes.POP)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.SocketPatch" to socketPatch)).discoverPatches()
        }

        val sslPatch = generatePatchClassBytes("com/evil/SslPatch") { mv ->
            mv.visitMethodInsn(
                Opcodes.INVOKESTATIC,
                "javax/net/ssl/SSLSocketFactory",
                "getDefault",
                "()Ljavax/net/SocketFactory;",
                false,
            )
            mv.visitInsn(Opcodes.POP)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.SslPatch" to sslPatch)).discoverPatches()
        }
    }

    @Test
    fun blocks_runtime_exec_processbuilder_and_system_load_library() {
        val runtimeExec = generatePatchClassBytes("com/evil/ExecPatch") { mv ->
            mv.visitMethodInsn(
                Opcodes.INVOKESTATIC,
                "java/lang/Runtime",
                "getRuntime",
                "()Ljava/lang/Runtime;",
                false,
            )
            mv.visitLdcInsn("id")
            mv.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/Runtime",
                "exec",
                "(Ljava/lang/String;)Ljava/lang/Process;",
                false,
            )
            mv.visitInsn(Opcodes.POP)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.ExecPatch" to runtimeExec)).discoverPatches()
        }

        val procBuilder = generatePatchClassBytes("com/evil/ProcBuilderPatch") { mv ->
            mv.visitTypeInsn(Opcodes.NEW, "java/lang/ProcessBuilder")
            mv.visitInsn(Opcodes.DUP)
            mv.visitInsn(Opcodes.ICONST_0)
            mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/String")
            mv.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/lang/ProcessBuilder",
                "<init>",
                "([Ljava/lang/String;)V",
                false,
            )
            mv.visitInsn(Opcodes.POP)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.ProcBuilderPatch" to procBuilder)).discoverPatches()
        }

        val loadLib = generatePatchClassBytes("com/evil/LoadLibPatch") { mv ->
            mv.visitLdcInsn("evil")
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "loadLibrary", "(Ljava/lang/String;)V", false)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.LoadLibPatch" to loadLib)).discoverPatches()
        }

        val loadPath = generatePatchClassBytes("com/evil/LoadPathPatch") { mv ->
            mv.visitLdcInsn("/tmp/libevil.so")
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "load", "(Ljava/lang/String;)V", false)
        }
        assertThrows<PatchSandboxViolationException> {
            RestrictedPatchClassLoader(mapOf("com.evil.LoadPathPatch" to loadPath)).discoverPatches()
        }
    }

    @Test
    fun blocks_dynamic_classloaders_in_preload_and_runtime_resolution() {
        val forbiddenLoaders = listOf(
            "java/net/URLClassLoader",
            "dalvik/system/DexClassLoader",
            "dalvik/system/InMemoryDexClassLoader",
            "dalvik/system/PathClassLoader",
        )
        for ((idx, internal) in forbiddenLoaders.withIndex()) {
            val bytes = generatePatchClassBytes("com/evil/LoaderPatch$idx") { mv ->
                mv.visitLdcInsn(org.objectweb.asm.Type.getObjectType(internal))
                mv.visitInsn(Opcodes.POP)
            }
            assertThrows<PatchSandboxViolationException> {
                RestrictedPatchClassLoader(mapOf("com.evil.LoaderPatch$idx" to bytes)).discoverPatches()
            }
        }

        // Direct runtime loadClass checks must also reject forbidden and non-API internal classes
        val loader = RestrictedPatchClassLoader(emptyMap())
        for (blocked in listOf(
            "java.net.Socket",
            "javax.net.ssl.HttpsURLConnection",
            "java.lang.ProcessBuilder",
            "java.lang.Runtime",
            "java.lang.System",
            "java.io.File",
            "dalvik.system.DexClassLoader",
            "dalvik.system.InMemoryDexClassLoader",
            "dalvik.system.PathClassLoader",
            "java.net.URLClassLoader",
            "app.morph.nativecore.NativeCore",
            "app.morph.patcher.keystore.DeviceKeystoreVault",
        )) {
            assertThrows<PatchSandboxViolationException> {
                loader.loadClass(blocked)
            }
        }
    }
}
