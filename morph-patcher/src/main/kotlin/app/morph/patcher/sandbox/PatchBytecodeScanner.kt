package app.morph.patcher.sandbox

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.ConstantDynamic
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.Handle
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type

/**
 * Static pre-load scan of `.class` entries inside a `.mrp` Patch Bundle.
 *
 * JVM bytecode can only name a class, field, or method through the constant pool, so walking the
 * whole pool covers every instruction, method reference, and attribute at once. Each name must be
 * allowed by [PatchSandboxPolicy] or belong to the bundle itself.
 */
internal object PatchBytecodeScanner {
    private const val TAG_CLASS = 7
    private const val TAG_STRING = 8
    private const val TAG_FIELD_REF = 9
    private const val TAG_METHOD_REF = 10
    private const val TAG_INTERFACE_METHOD_REF = 11
    private const val TAG_NAME_AND_TYPE = 12
    private const val TAG_METHOD_TYPE = 16
    private const val TAG_CONSTANT_DYNAMIC = 17

    /** Reflection is already impossible through the allowlist; these literals only signal intent. */
    private val FORBIDDEN_STRING_PREFIXES = listOf(
        "java.net.",
        "javax.net.",
        "java.lang.ProcessBuilder",
        "java.lang.Runtime",
        "dalvik.system.DexClassLoader",
        "dalvik.system.InMemoryDexClassLoader",
        "dalvik.system.PathClassLoader",
    )

    fun scan(className: String, bytecode: ByteArray, bundleClassNames: Set<String>) {
        val violations = LinkedHashSet<String>()
        try {
            val reader = ClassReader(bytecode)
            val declaredName = reader.className.replace('/', '.')
            if (declaredName != className) {
                violations += "entry declares class '$declaredName'"
            }
            if (PatchSandboxPolicy.isReserved(className)) {
                violations += "class name uses a namespace reserved for the host"
            }
            scanConstantPool(reader, bundleClassNames, violations)
            reader.accept(DeclarationVisitor(bundleClassNames, violations), ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
        } catch (e: RuntimeException) {
            throw PatchSandboxViolationException("Malformed .class bytecode for '$className': ${e.message}")
        }
        if (violations.isNotEmpty()) {
            throw PatchSandboxViolationException(
                "Patch class '$className' rejected by pre-load scan: ${violations.joinToString("; ")}"
            )
        }
    }

    private fun scanConstantPool(reader: ClassReader, bundle: Set<String>, violations: MutableSet<String>) {
        val buffer = CharArray(reader.maxStringLength)
        for (index in 1 until reader.itemCount) {
            val offset = reader.getItem(index)
            if (offset == 0) continue // second slot of long and double
            when (reader.readByte(offset - 1)) {
                TAG_CLASS -> checkMention(
                    Type.getObjectType(reader.readUTF8(offset, buffer)), bundle, violations,
                )
                TAG_STRING -> {
                    val literal = reader.readUTF8(offset, buffer)
                    if (FORBIDDEN_STRING_PREFIXES.any(literal::startsWith)) {
                        violations += "forbidden reflective class literal '$literal'"
                    }
                }
                TAG_FIELD_REF, TAG_METHOD_REF, TAG_INTERFACE_METHOD_REF -> {
                    val owner = elementType(Type.getObjectType(reader.readClass(offset, buffer)))
                    val member = reader.readUTF8(reader.getItem(reader.readUnsignedShort(offset + 2)), buffer)
                    checkMember(owner, member, bundle, violations)
                }
                TAG_NAME_AND_TYPE -> checkMention(
                    Type.getType(reader.readUTF8(offset + 2, buffer)), bundle, violations,
                )
                TAG_METHOD_TYPE -> checkMention(
                    Type.getType(reader.readUTF8(offset, buffer)), bundle, violations,
                )
                TAG_CONSTANT_DYNAMIC -> violations += "constant dynamic is not supported"
            }
        }
    }

    private fun checkMember(owner: Type, member: String, bundle: Set<String>, violations: MutableSet<String>) {
        if (owner.sort != Type.OBJECT) return
        val name = owner.className
        // A bootstrap factory is useless without a Lookup, and no allowed member can produce one.
        if (name in bundle || PatchSandboxPolicy.isMemberAccessAllowed(name) ||
            name in PatchSandboxPolicy.SAFE_BOOTSTRAP_CLASSES
        ) {
            return
        }
        violations += "forbidden member access '$name.$member'"
    }

    private fun checkMention(type: Type, bundle: Set<String>, violations: MutableSet<String>) {
        when (type.sort) {
            Type.ARRAY -> checkMention(type.elementType, bundle, violations)
            Type.METHOD -> {
                checkMention(type.returnType, bundle, violations)
                type.argumentTypes.forEach { checkMention(it, bundle, violations) }
            }
            Type.OBJECT -> {
                val name = type.className
                if (name !in bundle && !PatchSandboxPolicy.isMentionAllowed(name)) {
                    violations += "forbidden type reference '$name'"
                }
            }
        }
    }

    private fun elementType(type: Type): Type = if (type.sort == Type.ARRAY) type.elementType else type

    /** Covers what the constant pool stores as plain UTF-8: declarations and bootstrap owners. */
    private class DeclarationVisitor(
        private val bundle: Set<String>,
        private val violations: MutableSet<String>,
    ) : ClassVisitor(Opcodes.ASM9) {
        override fun visitField(
            access: Int,
            name: String,
            descriptor: String,
            signature: String?,
            value: Any?,
        ): FieldVisitor? {
            checkDeclaration(Type.getType(descriptor), "field '$name'")
            return null
        }

        override fun visitMethod(
            access: Int,
            name: String,
            descriptor: String,
            signature: String?,
            exceptions: Array<out String>?,
        ): MethodVisitor {
            if (access and Opcodes.ACC_NATIVE != 0) violations += "native method '$name' is forbidden"
            checkDeclaration(Type.getMethodType(descriptor), "method '$name'")

            return object : MethodVisitor(Opcodes.ASM9) {
                override fun visitInvokeDynamicInsn(
                    name: String,
                    descriptor: String,
                    bootstrapMethodHandle: Handle,
                    vararg bootstrapMethodArguments: Any,
                ) {
                    val owner = bootstrapMethodHandle.owner.replace('/', '.')
                    if (owner !in PatchSandboxPolicy.SAFE_BOOTSTRAP_CLASSES) {
                        violations += "forbidden invokedynamic bootstrap '$owner.${bootstrapMethodHandle.name}'"
                    }
                    if (bootstrapMethodArguments.any { it is ConstantDynamic }) {
                        violations += "constant dynamic is not supported"
                    }
                }
            }
        }

        /** Bundle code has no reason to declare a `Lookup` or `CallSite`; that is a custom bootstrap. */
        private fun checkDeclaration(type: Type, site: String) {
            checkMention(type, bundle, violations)
            if ("Ljava/lang/invoke/" in type.descriptor) {
                violations += "$site must not declare java.lang.invoke types"
            }
        }
    }
}
