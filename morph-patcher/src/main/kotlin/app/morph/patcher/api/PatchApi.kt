package app.morph.patcher.api

import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction

/**
 * Contract implemented by every Patch packaged inside a `.mrp` Patch Bundle.
 * Only classes under `app.morph.patcher.api.*` (plus safe JDK/Kotlin primitives and dexlib2 AST
 * types) are exposed to Patch bytecode inside `RestrictedPatchClassLoader`.
 */
interface MorphPatch {
    val id: String
    val name: String
    val description: String
        get() = ""
    val targetPackages: Set<String>
        get() = emptySet()

    fun apply(context: PatchExecutionContext)
}

/**
 * Declarative instruction filter used inside a [Fingerprint] for Dalvik bytecode matching with
 * full backtracking support.
 */
sealed class InstructionFilter {
    data class Opcode(val opcodeName: String) : InstructionFilter()
    data class OpcodeOneOf(val opcodeNames: Set<String>) : InstructionFilter()
    data class StringConst(val value: String) : InstructionFilter()
    data class WideLiteral(val value: Long) : InstructionFilter()
    data class MethodCall(
        val definingClass: String? = null,
        val name: String? = null,
        val returnType: String? = null,
    ) : InstructionFilter()

    data class FieldAccess(
        val definingClass: String? = null,
        val name: String? = null,
        val type: String? = null,
    ) : InstructionFilter()

    data object AnyInstruction : InstructionFilter()
    data class SkipUpTo(val maxInstructions: Int) : InstructionFilter() {
        init {
            require(maxInstructions >= 0) { "SkipUpTo.maxInstructions must be >= 0" }
        }
    }
}

/**
 * Declarative pattern matching a target method across obfuscated DEX files by class structure,
 * method signature, string constants, resolved ARSC resource ID literals, numeric literals,
 * and Dalvik instruction sequence.
 */
data class Fingerprint(
    val classDescriptor: String? = null,
    val superclass: String? = null,
    val interfaces: List<String> = emptyList(),
    val classAccessFlags: Int? = null,
    val methodName: String? = null,
    val returnType: String? = null,
    val parameters: List<String>? = null,
    val methodAccessFlags: Int? = null,
    val strings: List<String> = emptyList(),
    val resourceNames: List<String> = emptyList(),
    val literals: List<Long> = emptyList(),
    val opcodes: List<InstructionFilter> = emptyList(),
)

data class FingerprintMatch(
    val classDescriptor: String,
    val methodName: String,
    val parameterTypes: List<String>,
    val returnType: String,
    val dexIndex: Int,
    val instructionStartIndex: Int,
    val instructionEndIndex: Int,
    val matchedInstructionIndices: List<Int>,
)

interface BytecodeEditor {
    fun replaceMethodReturnBoolean(match: FingerprintMatch, returnValue: Boolean)
    fun replaceMethodReturnVoid(match: FingerprintMatch)
    fun replaceMethodReturnString(match: FingerprintMatch, value: String)
    fun replaceMethodInstructions(
        match: FingerprintMatch,
        instructions: List<Instruction>,
        registerCount: Int? = null,
    )

    fun transformClass(classDescriptor: String, transformer: (ClassDef) -> ClassDef)
}

interface ResourceEditor {
    fun resolveResourceId(typeName: String, entryName: String): Int?
    fun getStringResource(entryName: String): String?
    fun setStringResource(entryName: String, newValue: String): Boolean
    fun setManifestMetaData(name: String, value: String)
}

interface PatchExecutionContext {
    val targetPackage: String
    val bytecode: BytecodeEditor
    val resources: ResourceEditor
    fun findMatch(fingerprint: Fingerprint): FingerprintMatch?
    fun findAllMatches(fingerprint: Fingerprint): List<FingerprintMatch>
    fun log(message: String)
}
