package app.morph.patcher.fingerprint

import app.morph.patcher.api.Fingerprint
import app.morph.patcher.api.FingerprintMatch
import app.morph.patcher.api.InstructionFilter
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

// Not a data class: candidate sets rely on cheap identity hashing.
internal class IndexedMethod(
    val dexIndex: Int,
    val classDef: ClassDef,
    val method: Method,
    val parameterTypes: List<String>,
    val instructions: List<Instruction>,
    val stringConstants: Set<String>,
    val wideLiterals: Set<Long>,
)

internal class DexMethodIndex(
    val allMethods: List<IndexedMethod>,
    val byClassDescriptor: Map<String, List<IndexedMethod>>,
    val byMethodName: Map<String, List<IndexedMethod>>,
    val byString: Map<String, List<IndexedMethod>>,
    val byLiteral: Map<Long, List<IndexedMethod>>,
)

/**
 * Background-indexed Dalvik [Fingerprint] matcher supporting class structure, method signature,
 * string constants, ARSC-resolved resource ID literals, numeric literals, and instruction
 * sequences with full backtracking.
 */
class DexFingerprintEngine(
    dexFiles: List<DexFile>,
    private val resourceIdResolver: (typeName: String, entryName: String) -> Int? = { _, _ -> null },
) : AutoCloseable {

    private val executor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "morph-dex-indexer").apply { isDaemon = true }
    }

    private val indexFuture: CompletableFuture<DexMethodIndex> = CompletableFuture.supplyAsync(
        { buildIndex(dexFiles) },
        executor,
    )

    fun findMatch(fingerprint: Fingerprint): FingerprintMatch? =
        findAllMatches(fingerprint).firstOrNull()

    fun findAllMatches(fingerprint: Fingerprint): List<FingerprintMatch> {
        val index = indexFuture.join()

        val resolvedResourceLiterals = mutableListOf<Long>()
        for (resName in fingerprint.resourceNames) {
            val slash = resName.indexOf('/')
            require(slash > 0 && slash < resName.length - 1) {
                "Invalid resourceName '$resName'; expected 'type/entry' (e.g. 'string/app_name')"
            }
            val typeName = resName.substring(0, slash)
            val entryName = resName.substring(slash + 1)
            val resId = resourceIdResolver(typeName, entryName) ?: return emptyList()
            resolvedResourceLiterals += resId.toLong()
        }

        val requiredLiterals = fingerprint.literals + resolvedResourceLiterals

        val candidates = narrowCandidates(index, fingerprint, requiredLiterals)
        val matches = mutableListOf<FingerprintMatch>()

        for (candidate in candidates) {
            if (!matchesClassAndMethodHeader(candidate, fingerprint)) continue
            if (!candidate.stringConstants.containsAll(fingerprint.strings)) continue
            if (!candidate.wideLiterals.containsAll(requiredLiterals)) continue

            if (fingerprint.opcodes.isEmpty()) {
                matches += FingerprintMatch(
                    classDescriptor = candidate.classDef.type,
                    methodName = candidate.method.name,
                    parameterTypes = candidate.parameterTypes,
                    returnType = candidate.method.returnType,
                    dexIndex = candidate.dexIndex,
                    instructionStartIndex = 0,
                    instructionEndIndex = (candidate.instructions.size - 1).coerceAtLeast(0),
                    matchedInstructionIndices = emptyList(),
                )
            } else {
                val matchedIndices = findOpcodePatternWithBacktracking(
                    candidate.instructions,
                    fingerprint.opcodes,
                )
                if (matchedIndices != null) {
                    val start = matchedIndices.firstOrNull() ?: 0
                    val end = matchedIndices.lastOrNull() ?: start
                    matches += FingerprintMatch(
                        classDescriptor = candidate.classDef.type,
                        methodName = candidate.method.name,
                        parameterTypes = candidate.parameterTypes,
                        returnType = candidate.method.returnType,
                        dexIndex = candidate.dexIndex,
                        instructionStartIndex = start,
                        instructionEndIndex = end,
                        matchedInstructionIndices = matchedIndices,
                    )
                }
            }
        }

        return matches
    }

    override fun close() {
        executor.shutdownNow()
    }

    private fun narrowCandidates(
        index: DexMethodIndex,
        fp: Fingerprint,
        requiredLiterals: List<Long>,
    ): List<IndexedMethod> {
        val buckets = mutableListOf<List<IndexedMethod>>()

        if (fp.classDescriptor != null) {
            buckets += index.byClassDescriptor[fp.classDescriptor] ?: return emptyList()
        }
        if (fp.methodName != null) {
            buckets += index.byMethodName[fp.methodName] ?: return emptyList()
        }
        for (s in fp.strings) {
            buckets += index.byString[s] ?: return emptyList()
        }
        for (lit in requiredLiterals) {
            buckets += index.byLiteral[lit] ?: return emptyList()
        }

        if (buckets.isEmpty()) return index.allMethods

        buckets.sortBy { it.size }
        var current = buckets[0]
        for (i in 1 until buckets.size) {
            val allowed = buckets[i].toHashSet()
            current = current.filter { it in allowed }
            if (current.isEmpty()) return emptyList()
        }
        return current
    }

    private fun matchesClassAndMethodHeader(c: IndexedMethod, fp: Fingerprint): Boolean {
        if (fp.classDescriptor != null && c.classDef.type != fp.classDescriptor) return false
        if (fp.superclass != null && c.classDef.superclass != fp.superclass) return false
        if (fp.interfaces.isNotEmpty() && !c.classDef.interfaces.containsAll(fp.interfaces)) return false
        if (fp.classAccessFlags != null && (c.classDef.accessFlags and fp.classAccessFlags) != fp.classAccessFlags) {
            return false
        }
        if (fp.methodName != null && c.method.name != fp.methodName) return false
        if (fp.returnType != null && c.method.returnType != fp.returnType) return false
        if (fp.parameters != null && c.parameterTypes != fp.parameters) return false
        if (fp.methodAccessFlags != null && (c.method.accessFlags and fp.methodAccessFlags) != fp.methodAccessFlags) {
            return false
        }
        return true
    }

    private fun findOpcodePatternWithBacktracking(
        instructions: List<Instruction>,
        filters: List<InstructionFilter>,
    ): List<Int>? {
        if (filters.isEmpty()) return emptyList()
        // Remembers dead (instruction, filter) states so stacked SkipUpTo filters stay polynomial.
        val deadStates = HashSet<Long>()
        for (startIdx in instructions.indices) {
            val matched = ArrayList<Int>(filters.size)
            if (matchRecursive(instructions, startIdx, filters, 0, matched, deadStates)) {
                return matched
            }
        }
        return null
    }

    private fun matchRecursive(
        instructions: List<Instruction>,
        instrIdx: Int,
        filters: List<InstructionFilter>,
        filterIdx: Int,
        matched: MutableList<Int>,
        deadStates: MutableSet<Long>,
    ): Boolean {
        if (filterIdx == filters.size) return true
        val state = instrIdx.toLong() shl 32 or filterIdx.toLong()
        if (state in deadStates) return false

        val found = when (val filter = filters[filterIdx]) {
            is InstructionFilter.SkipUpTo -> {
                val maxPossible = minOf(filter.maxInstructions, instructions.size - instrIdx)
                for (skip in 0..maxPossible) {
                    val savedSize = matched.size
                    if (matchRecursive(instructions, instrIdx + skip, filters, filterIdx + 1, matched, deadStates)) {
                        return true
                    }
                    while (matched.size > savedSize) {
                        matched.removeAt(matched.lastIndex)
                    }
                }
                false
            }
            else -> {
                if (instrIdx < instructions.size && matchesSingleInstruction(instructions[instrIdx], filter)) {
                    matched.add(instrIdx)
                    val rest = matchRecursive(instructions, instrIdx + 1, filters, filterIdx + 1, matched, deadStates)
                    if (!rest) matched.removeAt(matched.lastIndex)
                    rest
                } else {
                    false
                }
            }
        }
        if (!found) deadStates += state
        return found
    }

    private fun matchesOpcodeName(opcode: com.android.tools.smali.dexlib2.Opcode, expected: String): Boolean {
        if (opcode.name.equals(expected, ignoreCase = true)) return true
        // Enum constant name (e.g. "CONST_4") vs smali mnemonic (e.g. "const/4")
        val normalizedExpected = expected.replace('_', '/').replace('-', '/')
        val normalizedMnemonic = opcode.name.replace('_', '/').replace('-', '/')
        return normalizedMnemonic.equals(normalizedExpected, ignoreCase = true)
    }

    private fun matchesSingleInstruction(instr: Instruction, filter: InstructionFilter): Boolean {
        return when (filter) {
            is InstructionFilter.AnyInstruction -> true
            is InstructionFilter.Opcode -> matchesOpcodeName(instr.opcode, filter.opcodeName)
            is InstructionFilter.OpcodeOneOf -> filter.opcodeNames.any {
                matchesOpcodeName(instr.opcode, it)
            }
            is InstructionFilter.StringConst -> {
                val ref = (instr as? ReferenceInstruction)?.reference as? StringReference
                ref?.string == filter.value
            }
            is InstructionFilter.WideLiteral -> {
                val lit = when (instr) {
                    is NarrowLiteralInstruction -> instr.narrowLiteral.toLong()
                    is WideLiteralInstruction -> instr.wideLiteral
                    else -> return false
                }
                lit == filter.value
            }
            is InstructionFilter.MethodCall -> {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: return false
                if (filter.definingClass != null && ref.definingClass != filter.definingClass) return false
                if (filter.name != null && ref.name != filter.name) return false
                if (filter.returnType != null && ref.returnType != filter.returnType) return false
                true
            }
            is InstructionFilter.FieldAccess -> {
                val ref = (instr as? ReferenceInstruction)?.reference as? FieldReference ?: return false
                if (filter.definingClass != null && ref.definingClass != filter.definingClass) return false
                if (filter.name != null && ref.name != filter.name) return false
                if (filter.type != null && ref.type != filter.type) return false
                true
            }
            is InstructionFilter.SkipUpTo -> false
        }
    }

    private fun buildIndex(dexFiles: List<DexFile>): DexMethodIndex {
        val all = mutableListOf<IndexedMethod>()
        val byClass = HashMap<String, MutableList<IndexedMethod>>()
        val byMethod = HashMap<String, MutableList<IndexedMethod>>()
        val byString = HashMap<String, MutableList<IndexedMethod>>()
        val byLiteral = HashMap<Long, MutableList<IndexedMethod>>()

        for ((dexIdx, dex) in dexFiles.withIndex()) {
            for (classDef in dex.classes) {
                for (method in classDef.methods) {
                    val instructions = method.implementation?.instructions?.toList() ?: emptyList()
                    val strings = HashSet<String>()
                    val literals = HashSet<Long>()
                    for (instr in instructions) {
                        if (instr is ReferenceInstruction) {
                            val ref = instr.reference
                            if (ref is StringReference) {
                                strings.add(ref.string)
                            }
                        }
                        when (instr) {
                            is NarrowLiteralInstruction -> literals.add(instr.narrowLiteral.toLong())
                            is WideLiteralInstruction -> literals.add(instr.wideLiteral)
                        }
                    }

                    val indexed = IndexedMethod(
                        dexIndex = dexIdx,
                        classDef = classDef,
                        method = method,
                        parameterTypes = method.parameterTypes.map { it.toString() },
                        instructions = instructions,
                        stringConstants = strings,
                        wideLiterals = literals,
                    )

                    all.add(indexed)
                    byClass.computeIfAbsent(classDef.type) { mutableListOf() }.add(indexed)
                    byMethod.computeIfAbsent(method.name) { mutableListOf() }.add(indexed)
                    for (s in strings) {
                        byString.computeIfAbsent(s) { mutableListOf() }.add(indexed)
                    }
                    for (lit in literals) {
                        byLiteral.computeIfAbsent(lit) { mutableListOf() }.add(indexed)
                    }
                }
            }
        }

        return DexMethodIndex(
            allMethods = all,
            byClassDescriptor = byClass,
            byMethodName = byMethod,
            byString = byString,
            byLiteral = byLiteral,
        )
    }
}
