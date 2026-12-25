package app.morph.patcher.engine

import app.morph.nativecore.NativeCore
import app.morph.patcher.api.BytecodeEditor
import app.morph.patcher.api.FingerprintMatch
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import java.io.ByteArrayInputStream
import java.nio.file.Path
import java.util.zip.ZipFile

data class PatchedDexResult(
    val dexEntries: Map<String, ByteArray>,
    val strippedOriginalClasses: List<String>,
    val addedOrModifiedClasses: List<String>,
)

/**
 * Manages Target APK DEX buffers, records Patch bytecode transformations, strips modified/overridden
 * class_defs in-place through [NativeCore.stripDexClasses], and merges Runtime Extension (`.mre`)
 * classes into clean non-colliding DEX outputs.
 */
class DexPatchWorkspace(
    private val originalDexEntries: List<Pair<String, ByteArray>>,
    private val apiLevel: Int = 26,
) : BytecodeEditor {

    companion object {
        private val DEX_ENTRY_REGEX = Regex("""^classes(\d*)\.dex$""")

        fun loadFromApk(apkPath: Path, apiLevel: Int = 26): DexPatchWorkspace {
            val found = mutableListOf<Pair<Int, Pair<String, ByteArray>>>()
            ZipFile(apkPath.toFile()).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val match = DEX_ENTRY_REGEX.matchEntire(entry.name) ?: continue
                    val idx = match.groupValues[1].takeIf { it.isNotEmpty() }?.toInt() ?: 1
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    found += idx to (entry.name to bytes)
                }
            }
            require(found.isNotEmpty()) {
                "Target APK contains no classes*.dex entries: $apkPath"
            }
            found.sortBy { it.first }
            return DexPatchWorkspace(found.map { it.second }, apiLevel)
        }
    }

    private val opcodes: Opcodes = Opcodes.forApi(apiLevel)
    val dexFiles: List<DexFile> = originalDexEntries.map { (_, bytes) ->
        DexBackedDexFile.fromInputStream(opcodes, ByteArrayInputStream(bytes))
    }

    private val classLocationByDescriptor: Map<String, Pair<Int, ClassDef>> = buildMap {
        dexFiles.forEachIndexed { dexIndex, dexFile ->
            for (classDef in dexFile.classes) {
                put(classDef.type, dexIndex to classDef)
            }
        }
    }

    private val modifiedClasses = LinkedHashMap<String, ClassDef>()

    override fun replaceMethodReturnBoolean(match: FingerprintMatch, returnValue: Boolean) {
        val instructions = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, if (returnValue) 1 else 0),
            ImmutableInstruction11x(Opcode.RETURN, 0),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    override fun replaceMethodReturnVoid(match: FingerprintMatch) {
        val instructions = listOf(
            ImmutableInstruction10x(Opcode.RETURN_VOID),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    override fun replaceMethodReturnString(match: FingerprintMatch, value: String) {
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(value)),
            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    override fun replaceMethodInstructions(
        match: FingerprintMatch,
        instructions: List<Instruction>,
        registerCount: Int?,
    ) {
        transformClass(match.classDescriptor) { classDef ->
            val updatedMethods = classDef.methods.map { method ->
                val params = method.parameterTypes.map { it.toString() }
                if (method.name == match.methodName &&
                    method.returnType == match.returnType &&
                    params == match.parameterTypes
                ) {
                    val existingRegs = method.implementation?.registerCount ?: 1
                    val paramRegs = computeParameterRegisterCount(method.accessFlags, params)
                    val regs = maxOf(registerCount ?: existingRegs, paramRegs + 1)
                    ImmutableMethod(
                        method.definingClass,
                        method.name,
                        method.parameters,
                        method.returnType,
                        method.accessFlags,
                        method.annotations,
                        method.hiddenApiRestrictions,
                        ImmutableMethodImplementation(regs, instructions, null, null),
                    )
                } else {
                    method
                }
            }
            ImmutableClassDef(
                classDef.type,
                classDef.accessFlags,
                classDef.superclass,
                classDef.interfaces,
                classDef.sourceFile,
                classDef.annotations,
                classDef.fields,
                updatedMethods,
            )
        }
    }

    override fun transformClass(classDescriptor: String, transformer: (ClassDef) -> ClassDef) {
        val current = modifiedClasses[classDescriptor]
            ?: classLocationByDescriptor[classDescriptor]?.second
            ?: throw IllegalArgumentException("Class '$classDescriptor' not found in Target APK DEX files")
        val updated = transformer(current)
        modifiedClasses[classDescriptor] = ImmutableClassDef.of(updated)
    }

    /**
     * Produces the final set of `classes*.dex` entries:
     * 1. Parses all Runtime Extension (`.mre`) DEX payloads.
     * 2. Strips modified and `.mre`-overridden class_defs in-place from original DEX buffers via
     *    [NativeCore.stripDexClasses].
     * 3. Writes modified classes + `.mre` classes into a clean DEX without duplicate class definitions.
     */
    fun buildPatchedDexEntries(runtimeExtensions: List<Pair<String, ByteArray>>): PatchedDexResult {
        val mreClasses = LinkedHashMap<String, ClassDef>()
        for ((extName, extBytes) in runtimeExtensions) {
            val extDex = try {
                DexBackedDexFile.fromInputStream(opcodes, ByteArrayInputStream(extBytes))
            } catch (e: Exception) {
                throw IllegalArgumentException(
                    "Invalid Runtime Extension DEX '$extName': ${e.message}",
                    e,
                )
            }
            for (cls in extDex.classes) {
                if (mreClasses.containsKey(cls.type)) {
                    throw IllegalStateException(
                        "Duplicate class definition '${cls.type}' across Runtime Extensions"
                    )
                }
                mreClasses[cls.type] = ImmutableClassDef.of(cls)
            }
        }

        // Combined overlay classes: modified original classes + Runtime Extension classes
        // (if a Patch explicitly modified a class, keep the Patch's version; otherwise take .mre)
        val overlayClasses = LinkedHashMap<String, ClassDef>()
        overlayClasses.putAll(mreClasses)
        overlayClasses.putAll(modifiedClasses)

        if (overlayClasses.isEmpty()) {
            return PatchedDexResult(
                dexEntries = originalDexEntries.toMap(),
                strippedOriginalClasses = emptyList(),
                addedOrModifiedClasses = emptyList(),
            )
        }

        // Determine which original classes need to be stripped in-place per DEX
        val toStripPerDex = HashMap<Int, MutableSet<String>>()
        val allStripped = mutableListOf<String>()
        for (descriptor in overlayClasses.keys) {
            val loc = classLocationByDescriptor[descriptor]
            if (loc != null) {
                toStripPerDex.computeIfAbsent(loc.first) { LinkedHashSet() }.add(descriptor)
                allStripped += descriptor
            }
        }

        val finalDexList = mutableListOf<ByteArray>()
        for ((dexIdx, pair) in originalDexEntries.withIndex()) {
            val origBytes = pair.second
            val stripSet = toStripPerDex[dexIdx]
            if (stripSet.isNullOrEmpty()) {
                finalDexList += origBytes
            } else {
                val strippedBytes = NativeCore.stripDexClasses(origBytes, stripSet)
                // Check how many classes remain in the stripped DEX
                val parsed = DexBackedDexFile.fromInputStream(opcodes, ByteArrayInputStream(strippedBytes))
                if (parsed.classes.isNotEmpty()) {
                    finalDexList += strippedBytes
                }
            }
        }

        // Write overlay (modified + .mre) classes into a new DEX via DexPool
        val pool = DexPool(opcodes)
        for (cls in overlayClasses.values) {
            pool.internClass(cls)
        }
        val dataStore = MemoryDataStore()
        pool.writeTo(dataStore)
        val overlayDexBytes = dataStore.data.copyOf(dataStore.size)
        finalDexList += overlayDexBytes

        val resultEntries = LinkedHashMap<String, ByteArray>()
        finalDexList.forEachIndexed { idx, bytes ->
            val name = if (idx == 0) "classes.dex" else "classes${idx + 1}.dex"
            resultEntries[name] = bytes
        }

        return PatchedDexResult(
            dexEntries = resultEntries,
            strippedOriginalClasses = allStripped.sorted(),
            addedOrModifiedClasses = overlayClasses.keys.sorted(),
        )
    }

    private fun computeParameterRegisterCount(accessFlags: Int, params: List<String>): Int {
        val isStatic = (accessFlags and com.android.tools.smali.dexlib2.AccessFlags.STATIC.value) != 0
        var regs = if (isStatic) 0 else 1
        for (p in params) {
            regs += if (p == "J" || p == "D") 2 else 1
        }
        return regs
    }
}
