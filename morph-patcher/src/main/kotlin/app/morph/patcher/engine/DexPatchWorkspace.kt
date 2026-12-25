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
    /** Classes that exist in the Target APK and were rewritten by a Patch. */
    val modifiedClasses: List<String>,
    /** Classes that exist in the Target APK but now come from a Runtime Extension. */
    val replacedClasses: List<String>,
    /** Classes that did not exist in the Target APK. */
    val addedClasses: List<String>,
)

/**
 * Manages Target APK DEX buffers, records Patch bytecode transformations, strips modified/overridden
 * class_defs in-place through [NativeCore.stripDexClasses], and merges Runtime Extension (`.mre`)
 * classes into clean non-colliding DEX outputs.
 */
class DexPatchWorkspace(
    private val originalDexEntries: List<Pair<String, ByteArray>>,
) : BytecodeEditor {

    companion object {
        private val DEX_ENTRY_REGEX = Regex("""^classes(\d*)\.dex$""")

        fun loadFromApk(apkPath: Path): DexPatchWorkspace {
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
            return DexPatchWorkspace(found.map { it.second })
        }
    }

    // Opcodes follow each DEX's own version; forcing one API level would misread newer opcodes.
    val dexFiles: List<DexFile> = originalDexEntries.map { (name, bytes) -> parseDex(name, bytes) }

    /** Multidex lookup order: the first DEX that defines a class wins on the device. */
    private val originalClasses: Map<String, ClassDef> = buildMap {
        for (classDef in dexFiles.flatMap { it.classes }) putIfAbsent(classDef.type, classDef)
    }

    private val modifiedClasses = LinkedHashMap<String, ClassDef>()

    private fun parseDex(name: String, bytes: ByteArray): DexBackedDexFile = try {
        DexBackedDexFile.fromInputStream(null, ByteArrayInputStream(bytes))
    } catch (e: Exception) {
        throw IllegalArgumentException("Invalid DEX '$name': ${e.message}", e)
    }

    override fun replaceMethodReturnBoolean(match: FingerprintMatch, returnValue: Boolean) {
        requireReturnType(match, "Z")
        val instructions = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, if (returnValue) 1 else 0),
            ImmutableInstruction11x(Opcode.RETURN, 0),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    override fun replaceMethodReturnVoid(match: FingerprintMatch) {
        requireReturnType(match, "V")
        val instructions = listOf(
            ImmutableInstruction10x(Opcode.RETURN_VOID),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    override fun replaceMethodReturnString(match: FingerprintMatch, value: String) {
        requireReturnType(match, "Ljava/lang/String;", "Ljava/lang/CharSequence;", "Ljava/lang/Object;")
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(value)),
            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0),
        )
        replaceMethodInstructions(match, instructions, registerCount = 1)
    }

    private fun requireReturnType(match: FingerprintMatch, vararg accepted: String) {
        require(match.returnType in accepted) {
            "Method ${match.classDescriptor}->${match.methodName} returns '${match.returnType}', expected ${accepted.joinToString(" or ")}"
        }
    }

    override fun replaceMethodInstructions(
        match: FingerprintMatch,
        instructions: List<Instruction>,
        registerCount: Int?,
    ) {
        transformClass(match.classDescriptor) { classDef ->
            var replaced = false
            val updatedMethods = classDef.methods.map { method ->
                val params = method.parameterTypes.map { it.toString() }
                if (method.name == match.methodName &&
                    method.returnType == match.returnType &&
                    params == match.parameterTypes
                ) {
                    val implementation = requireNotNull(method.implementation) {
                        "Method ${match.classDescriptor}->${match.methodName} has no bytecode to replace"
                    }
                    replaced = true
                    val paramRegs = computeParameterRegisterCount(method.accessFlags, params)
                    val regs = maxOf(registerCount ?: implementation.registerCount, paramRegs + 1)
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
            require(replaced) {
                "Method ${match.classDescriptor}->${match.methodName} not found while applying a Patch"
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
            ?: originalClasses[classDescriptor]
            ?: throw IllegalArgumentException("Class '$classDescriptor' not found in Target APK DEX files")
        val updated = transformer(current)
        require(updated.type == classDescriptor) {
            "Transforming '$classDescriptor' must not rename it to '${updated.type}'; new classes belong in a Runtime Extension"
        }
        modifiedClasses[classDescriptor] = ImmutableClassDef.of(updated)
    }

    /**
     * Produces the final set of `classes*.dex` entries. Rewritten classes and Runtime Extension
     * classes go into new DEX files at the end, and [NativeCore.stripDexClasses] removes their
     * original `class_defs` in-place so every class is defined exactly once.
     */
    fun buildPatchedDexEntries(runtimeExtensions: List<RuntimeExtensionPayload>): PatchedDexResult {
        val extensionDexFiles = runtimeExtensions.map { parseDex(it.entryName, it.dexBytes) }
        val overlay = LinkedHashMap<String, ClassDef>(modifiedClasses)
        for (classDef in extensionDexFiles.flatMap { it.classes }) {
            check(overlay.put(classDef.type, classDef) == null) {
                "Runtime Extension class '${classDef.type}' collides with a class from a Patch or another Runtime Extension"
            }
        }
        val extensionClasses = overlay.keys - modifiedClasses.keys

        val finalDexFiles = mutableListOf<ByteArray>()
        for ((index, entry) in originalDexEntries.withIndex()) {
            val dexClasses = dexFiles[index].classes.map { it.type }
            val toStrip = dexClasses.filter { it in overlay }
            when {
                toStrip.isEmpty() -> finalDexFiles += entry.second
                toStrip.size < dexClasses.size -> finalDexFiles += NativeCore.stripDexClasses(entry.second, toStrip)
                // A DEX that loses every class is dropped, so later entries move up without a gap.
            }
        }
        if (overlay.isNotEmpty()) {
            val newestApi = (dexFiles + extensionDexFiles).maxOf { it.opcodes.api }
            finalDexFiles += writeOverlayDexFiles(overlay.values, Opcodes.forApi(newestApi))
        }

        val dexEntries = finalDexFiles.withIndex().associateTo(LinkedHashMap()) { (index, bytes) ->
            (if (index == 0) "classes.dex" else "classes${index + 1}.dex") to bytes
        }
        verifyOverlayIsUnique(dexEntries, overlay.keys)

        return PatchedDexResult(
            dexEntries = dexEntries,
            modifiedClasses = modifiedClasses.keys.sorted(),
            replacedClasses = extensionClasses.filter { it in originalClasses }.sorted(),
            addedClasses = extensionClasses.filter { it !in originalClasses }.sorted(),
        )
    }

    /** Splits the overlay whenever one DEX would exceed the 64K reference limit. */
    private fun writeOverlayDexFiles(classes: Collection<ClassDef>, opcodes: Opcodes): List<ByteArray> {
        val written = mutableListOf<ByteArray>()
        var pool = DexPool(opcodes)
        var poolIsEmpty = true
        fun flush() {
            val store = MemoryDataStore()
            pool.writeTo(store)
            written += store.data.copyOf(store.size)
        }
        for (classDef in classes) {
            pool.mark()
            pool.internClass(classDef)
            if (pool.hasOverflowed()) {
                check(!poolIsEmpty) { "Class '${classDef.type}' alone exceeds the DEX reference limit" }
                pool.reset()
                flush()
                pool = DexPool(opcodes)
                pool.internClass(classDef)
            }
            poolIsEmpty = false
        }
        flush()
        return written
    }

    private fun verifyOverlayIsUnique(dexEntries: Map<String, ByteArray>, overlay: Set<String>) {
        val seen = HashSet<String>()
        for ((name, bytes) in dexEntries) {
            for (classDef in parseDex(name, bytes).classes) {
                check(classDef.type !in overlay || seen.add(classDef.type)) {
                    "Class '${classDef.type}' is still defined more than once after DEX stripping"
                }
            }
        }
        check(seen == overlay) { "Patched DEX files are missing classes: ${overlay - seen}" }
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
