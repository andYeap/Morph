package app.morph.patcher.audit

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.Annotation
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodHandleReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.AnnotationEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.EnumEncodedValue
import com.android.tools.smali.dexlib2.iface.value.FieldEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodHandleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodTypeEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue
import java.io.ByteArrayInputStream
import java.security.MessageDigest

/** A type or a member named by changed code. [member] is null for a plain type reference. */
internal data class CodeSymbol(val type: String, val member: String?, val site: String)

internal class DexAuditResult(
    val addedClasses: List<String>,
    val modifiedClasses: List<String>,
    /** Target classes, by descriptor, that the candidate no longer defines. */
    val removedClasses: List<String>,
    val symbols: List<CodeSymbol>,
    /** String literal to the first place that holds it. */
    val strings: Map<String, String>,
    val findings: List<String>,
    /** Candidate classes that are class loaders by inheritance. */
    val classLoaderSubclasses: Set<String>,
)

/**
 * Compares the classes Android would load from both APKs and collects what new or changed code
 * references. Untouched methods of the Target APK are not reported.
 */
internal object DexAudit {
    private class Loaded(val digest: String, val definition: ClassDef)

    fun compare(before: Map<String, ByteArray>, after: Map<String, ByteArray>): DexAuditResult {
        val old = load(before)
        val new = load(after)
        val findings = mutableListOf<String>()
        val ignored = after.keys - loadOrder(after).toSet()
        if (ignored.isNotEmpty()) findings += "DEX: ${ignored.sorted()} is outside the classes*.dex sequence"

        val added = sortedSetOf<String>()
        val modified = sortedSetOf<String>()
        val symbols = LinkedHashSet<CodeSymbol>()
        val strings = LinkedHashMap<String, String>()

        for ((type, candidate) in new) {
            val original = old[type]
            if (original != null && original.digest == candidate.digest) continue
            val changes = Collector(symbols, strings)
            val changed = changes.compare(original?.definition, candidate.definition)
            if (original == null) added += type else if (changed) modified += type
        }
        return DexAuditResult(
            added.toList(), modified.toList(), (old.keys - new.keys).sorted(), symbols.toList(), strings, findings,
            CodeRisks.classLoaderSubclasses(new.mapValues { it.value.definition.superclass }),
        )
    }

    /** `classes.dex`, `classes2.dex`, and so on until the first gap: what Android actually loads. */
    private fun loadOrder(entries: Map<String, ByteArray>): List<String> = buildList {
        var name = "classes.dex"
        var index = 1
        while (name in entries) {
            add(name)
            index++
            name = "classes$index.dex"
        }
    }

    private fun load(entries: Map<String, ByteArray>): Map<String, Loaded> {
        val classes = LinkedHashMap<String, Loaded>()
        for (name in loadOrder(entries)) {
            val bytes = entries.getValue(name)
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            for (definition in DexBackedDexFile.fromInputStream(null, ByteArrayInputStream(bytes)).classes) {
                classes.putIfAbsent(definition.type, Loaded(digest, definition))
            }
        }
        require(classes.isNotEmpty()) { "APK has no readable classes.dex" }
        return classes
    }

    private class Collector(
        private val symbols: MutableSet<CodeSymbol>,
        private val strings: MutableMap<String, String>,
    ) {
        private var site = ""

        /** Collects from everything in [new] that differs from [old]; true when anything differs. */
        fun compare(old: ClassDef?, new: ClassDef): Boolean {
            var changed = false
            val oldMethods = old?.methods?.associate { signature(it) to fingerprint(it) }.orEmpty()
            for (method in new.methods) {
                if (oldMethods[signature(method)] == fingerprint(method)) continue
                changed = true
                site = "${new.type}->${method.name}"
                method(method)
            }
            site = new.type
            if (old == null || header(old) != header(new)) {
                changed = true
                new.superclass?.let(::type)
                new.interfaces.forEach(::type)
                annotations(new.annotations)
                for (field in new.fields) {
                    type(field.type)
                    annotations(field.annotations)
                    field.initialValue?.let(::value)
                }
            }
            return changed || (old != null && old.methods.count() != new.methods.count())
        }

        private fun header(definition: ClassDef): String = buildString {
            append(definition.accessFlags).append(definition.superclass).append(definition.interfaces.sorted())
            append(definition.annotations.map(::describe).sorted())
            append(
                definition.fields.map { field ->
                    "${field.name}:${field.type}:${field.accessFlags}:${field.initialValue?.let(::describe)}:" +
                        field.annotations.map(::describe).sorted()
                }.sorted()
            )
        }

        private fun describe(annotation: Annotation): String =
            "@${annotation.type}${annotation.elements.map { "${it.name}=${describe(it.value)}" }.sorted()}"

        private fun describe(value: EncodedValue): String = when (value) {
            is StringEncodedValue -> "s:${value.value}"
            is ArrayEncodedValue -> value.value.map(::describe).toString()
            is AnnotationEncodedValue -> "@${value.type}${value.elements.map { "${it.name}=${describe(it.value)}" }}"
            else -> value.toString().substringBefore('@') + ":" + com.android.tools.smali.dexlib2.formatter.DexFormatter
                .INSTANCE.getEncodedValue(value)
        }

        private fun signature(method: Method) =
            "${method.name}(${method.parameterTypes.joinToString("")})${method.returnType}"

        /** Everything that changes behaviour, but not offsets, which move when a DEX is rewritten. */
        private fun fingerprint(method: Method): String = buildString {
            append(method.accessFlags)
            append(method.annotations.map(::describe).sorted())
            append(method.parameters.map { parameter -> parameter.annotations.map(::describe).sorted() })
            val implementation = method.implementation ?: return@buildString
            append(implementation.registerCount)
            for (instruction in implementation.instructions) {
                append(';').append(instruction.opcode.name.removeSuffix("/jumbo").substringBefore('/'))
                operands(instruction)
            }
            for (block in implementation.tryBlocks) {
                append(";try").append(block.exceptionHandlers.map { it.exceptionType })
            }
        }

        private fun StringBuilder.operands(instruction: Instruction) {
            if (instruction is OneRegisterInstruction) append(" r").append(instruction.registerA)
            if (instruction is TwoRegisterInstruction) append(',').append(instruction.registerB)
            if (instruction is ThreeRegisterInstruction) append(',').append(instruction.registerC)
            if (instruction is FiveRegisterInstruction) {
                append(" ").append(instruction.registerCount).append(':').append(instruction.registerC)
                    .append(instruction.registerD).append(instruction.registerE).append(instruction.registerF)
                    .append(instruction.registerG)
            }
            if (instruction is RegisterRangeInstruction) {
                append(" ").append(instruction.startRegister).append('+').append(instruction.registerCount)
            }
            if (instruction is WideLiteralInstruction) append(" #").append(instruction.wideLiteral)
            if (instruction is ArrayPayload) append(instruction.arrayElements)
            for (reference in references(instruction)) {
                append(' ').append(
                    com.android.tools.smali.dexlib2.formatter.DexFormatter.INSTANCE.getReference(reference)
                )
            }
        }

        private fun references(instruction: Instruction): List<Reference> = buildList {
            if (instruction is ReferenceInstruction) add(instruction.reference)
            if (instruction is DualReferenceInstruction) add(instruction.reference2)
        }

        private fun method(method: Method) {
            if (AccessFlags.NATIVE.isSet(method.accessFlags)) symbols += CodeSymbol("native", "method", site)
            method.parameterTypes.forEach { type(it.toString()) }
            type(method.returnType)
            annotations(method.annotations)
            method.parameters.forEach { annotations(it.annotations) }
            val implementation = method.implementation ?: return
            for (instruction in implementation.instructions) references(instruction).forEach(::reference)
            for (block in implementation.tryBlocks) {
                block.exceptionHandlers.forEach { handler -> handler.exceptionType?.let(::type) }
            }
        }

        private fun type(descriptor: String) {
            symbols += CodeSymbol(descriptor.trimStart('['), null, site)
        }

        private fun string(text: String) {
            strings.putIfAbsent(text, site)
        }

        private fun reference(reference: Reference) {
            when (reference) {
                is StringReference -> string(reference.string)
                is TypeReference -> type(reference.type)
                is MethodReference -> {
                    symbols += CodeSymbol(reference.definingClass, reference.name, site)
                    reference.parameterTypes.forEach { type(it.toString()) }
                    type(reference.returnType)
                }
                is FieldReference -> {
                    symbols += CodeSymbol(reference.definingClass, reference.name, site)
                    type(reference.type)
                }
                is MethodProtoReference -> {
                    reference.parameterTypes.forEach { type(it.toString()) }
                    type(reference.returnType)
                }
                is MethodHandleReference -> {
                    symbols += CodeSymbol("method-handle", "constant", site)
                    reference(reference.memberReference)
                }
                is CallSiteReference -> {
                    symbols += CodeSymbol("invoke-custom", "call-site", site)
                    reference(reference.methodHandle)
                    reference.extraArguments.forEach(::value)
                }
                else -> throw IllegalArgumentException("Unknown DEX reference in $site")
            }
        }

        private fun annotations(annotations: Set<Annotation>) {
            for (annotation in annotations) {
                type(annotation.type)
                annotation.elements.forEach { value(it.value) }
            }
        }

        private fun value(value: EncodedValue) {
            when (value) {
                is StringEncodedValue -> string(value.value)
                is TypeEncodedValue -> type(value.value)
                is MethodEncodedValue -> reference(value.value)
                is FieldEncodedValue -> reference(value.value)
                is EnumEncodedValue -> reference(value.value)
                is MethodTypeEncodedValue -> reference(value.value)
                is MethodHandleEncodedValue -> reference(value.value)
                is ArrayEncodedValue -> value.value.forEach(::value)
                is AnnotationEncodedValue -> {
                    type(value.type)
                    value.elements.forEach { value(it.value) }
                }
                else -> Unit
            }
        }
    }
}
