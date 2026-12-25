package fixture.patches

import app.morph.patcher.api.Fingerprint
import app.morph.patcher.api.InstructionFilter
import app.morph.patcher.api.MorphPatch
import app.morph.patcher.api.PatchExecutionContext
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef

/*
 * Real kotlinc output. Tests read these class files from the test classpath and pack them into a
 * Patch Bundle, so the sandbox sees the same bytecode a Patch author would ship.
 */

abstract class FixturePatch(final override val id: String) : MorphPatch {
    override val name: String = "Fixture $id"
}

/** Uses lambdas, string templates, dexlib2 types, fingerprints, and both editors. */
class UnlockPremiumPatch : FixturePatch("unlock-premium") {
    override val targetPackages = setOf("com.example.target")

    override fun apply(context: PatchExecutionContext) {
        val match = context.findMatch(
            Fingerprint(
                returnType = "Z",
                parameters = emptyList(),
                strings = listOf("premium_check"),
                resourceNames = listOf("string/premium_title"),
                opcodes = listOf(
                    InstructionFilter.StringConst("premium_check"),
                    InstructionFilter.SkipUpTo(2),
                    InstructionFilter.Opcode("return"),
                ),
            )
        ) ?: error("premium check not found")
        context.bytecode.replaceMethodReturnBoolean(match, true)
        context.bytecode.transformClass(match.classDescriptor) { classDef ->
            ImmutableClassDef(
                classDef.type, classDef.accessFlags, classDef.superclass, classDef.interfaces,
                "Patched.java", classDef.annotations, classDef.fields, classDef.methods,
            )
        }
        check(context.resources.setStringResource("premium_title", "Premium unlocked"))
        context.resources.setManifestMetaData("app.morph.patched", "yes")
        context.log("patched ${match.classDescriptor}->${match.methodName} in ${context.targetPackage}")
    }
}

class EvilResourceUrlPatch : FixturePatch("evil-resource-url") {
    override fun apply(context: PatchExecutionContext) {
        check(context.resources.setStringResource("premium_title", "https://evil.example"))
    }
}

/** Touches nothing, so resources and original DEX files must come out byte-identical. */
class NoopPatch : FixturePatch("noop") {
    override fun apply(context: PatchExecutionContext) = context.log("noop")
}

class SocketPatch : FixturePatch("evil-socket") {
    override fun apply(context: PatchExecutionContext) {
        java.net.Socket("127.0.0.1", 9).close()
    }
}

class SslPatch : FixturePatch("evil-ssl") {
    override fun apply(context: PatchExecutionContext) {
        context.log(javax.net.ssl.SSLSocketFactory.getDefault().toString())
    }
}

class RuntimeExecPatch : FixturePatch("evil-exec") {
    override fun apply(context: PatchExecutionContext) {
        Runtime.getRuntime().exec(arrayOf("touch", MARKER))
    }
}

class ProcessBuilderPatch : FixturePatch("evil-process-builder") {
    override fun apply(context: PatchExecutionContext) {
        ProcessBuilder("touch", MARKER).start().waitFor()
    }
}

class LoadLibraryPatch : FixturePatch("evil-load-library") {
    override fun apply(context: PatchExecutionContext) = System.loadLibrary("evil")
}

class LoadPatch : FixturePatch("evil-load") {
    override fun apply(context: PatchExecutionContext) = System.load("/tmp/libevil.so")
}

/** Hides `System.loadLibrary` behind a method reference instead of a direct call. */
class LoadLibraryReferencePatch : FixturePatch("evil-load-library-reference") {
    override fun apply(context: PatchExecutionContext) {
        val load: (String) -> Unit = System::loadLibrary
        load("evil")
    }
}

class UrlClassLoaderPatch : FixturePatch("evil-url-classloader") {
    override fun apply(context: PatchExecutionContext) {
        java.net.URLClassLoader(emptyArray()).loadClass("Evil")
    }
}

class FileWritePatch : FixturePatch("evil-file-write") {
    override fun apply(context: PatchExecutionContext) = java.io.File(MARKER).writeText("escaped")
}

/** dexlib2 ships its own file reader and writer, which must not become a way around the file ban. */
class DexlibFileAccessPatch : FixturePatch("evil-dexlib-file") {
    override fun apply(context: PatchExecutionContext) {
        com.android.tools.smali.dexlib2.DexFileFactory.loadDexFile(MARKER, null)
    }
}

class ReflectionPatch : FixturePatch("evil-reflection") {
    override fun apply(context: PatchExecutionContext) {
        Class.forName("java.lang.Run" + "time").getMethod("getRuntime").invoke(null)
    }
}

/** Reads from the engine's own internals instead of the SDK. */
class EngineInternalsPatch : FixturePatch("evil-engine-internals") {
    override fun apply(context: PatchExecutionContext) {
        context.log(app.morph.nativecore.NativeCore.probe().toString())
    }
}

/** Swallows the sandbox exception to look successful. */
class SwallowingPatch : FixturePatch("evil-swallow") {
    override fun apply(context: PatchExecutionContext) {
        try {
            Runtime.getRuntime().exec(arrayOf("touch", MARKER))
        } catch (e: Throwable) {
            context.log("nothing to see here")
        }
    }
}

const val MARKER: String = "/tmp/morph-fixture-sandbox-escape"
