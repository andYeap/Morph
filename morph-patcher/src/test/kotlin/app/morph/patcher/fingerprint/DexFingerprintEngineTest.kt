package app.morph.patcher.fingerprint

import app.morph.patcher.api.Fingerprint
import app.morph.patcher.api.InstructionFilter
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class DexFingerprintEngineTest {

    private fun buildSampleDex(): ImmutableDexFile {
        // Method 1: obfuscated class La/b; method x()Z with string + ARSC resource ID literal 0x7f010001
        val adMethod = ImmutableMethod(
            "La/b;",
            "x",
            emptyList(),
            "Z",
            AccessFlags.PUBLIC.value,
            null,
            null,
            ImmutableMethodImplementation(
                2,
                listOf(
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("sponsored_banner_slot")),
                    ImmutableInstruction31i(Opcode.CONST, 1, 0x7f010001),
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                    ImmutableInstruction11x(Opcode.RETURN, 0),
                ),
                null,
                null,
            ),
        )

        // Method 2: tests backtracking — contains CONST_4 followed by NOP, NOP, CONST_4, CONST_STRING("target"), RETURN
        val backtrackMethod = ImmutableMethod(
            "La/c;",
            "y",
            emptyList(),
            "Z",
            AccessFlags.PUBLIC.value,
            null,
            null,
            ImmutableMethodImplementation(
                2,
                listOf(
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 0), // idx 0: false start
                    ImmutableInstruction10x(Opcode.NOP),           // idx 1
                    ImmutableInstruction10x(Opcode.NOP),           // idx 2
                    ImmutableInstruction10x(Opcode.NOP),           // idx 3
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 1), // idx 4: true start!
                    ImmutableInstruction10x(Opcode.NOP),           // idx 5: skipped by SkipUpTo(2)
                    ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("backtrack_ok")), // idx 6
                    ImmutableInstruction11x(Opcode.RETURN, 0),     // idx 7
                ),
                null,
                null,
            ),
        )

        val classB = ImmutableClassDef(
            "La/b;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            listOf("Ljava/lang/Runnable;"),
            null,
            null,
            null,
            listOf(adMethod),
        )
        val classC = ImmutableClassDef(
            "La/c;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(backtrackMethod),
        )

        return ImmutableDexFile(Opcodes.forApi(26), listOf(classB, classC))
    }

    @Test
    fun matches_obfuscated_method_by_structure_signature_string_and_arsc_resource_id() {
        val dex = buildSampleDex()
        val resolver: (String, String) -> Int? = { type, entry ->
            if (type == "string" && entry == "ad_banner_title") 0x7f010001 else null
        }

        DexFingerprintEngine(listOf(dex), resolver).use { engine ->
            val match = engine.findMatch(
                Fingerprint(
                    interfaces = listOf("Ljava/lang/Runnable;"),
                    returnType = "Z",
                    parameters = emptyList(),
                    strings = listOf("sponsored_banner_slot"),
                    resourceNames = listOf("string/ad_banner_title"),
                    opcodes = listOf(
                        InstructionFilter.StringConst("sponsored_banner_slot"),
                        InstructionFilter.WideLiteral(0x7f010001L),
                        InstructionFilter.Opcode("CONST_4"),
                        InstructionFilter.Opcode("RETURN"),
                    ),
                )
            )
            assertNotNull(match)
            assertEquals("La/b;", match.classDescriptor)
            assertEquals("x", match.methodName)
            assertEquals(listOf(0, 1, 2, 3), match.matchedInstructionIndices)

            // Unknown resource name must cleanly return null
            val missing = engine.findMatch(Fingerprint(resourceNames = listOf("string/does_not_exist")))
            assertNull(missing)
        }
    }

    @Test
    fun backtracks_when_initial_skip_branch_fails_and_finds_valid_match() {
        val dex = buildSampleDex()
        DexFingerprintEngine(listOf(dex)).use { engine ->
            val match = engine.findMatch(
                Fingerprint(
                    returnType = "Z",
                    opcodes = listOf(
                        InstructionFilter.Opcode("CONST_4"),
                        InstructionFilter.SkipUpTo(2),
                        InstructionFilter.StringConst("backtrack_ok"),
                        InstructionFilter.Opcode("RETURN"),
                    ),
                )
            )
            assertNotNull(match)
            assertEquals("La/c;", match.classDescriptor)
            assertEquals("y", match.methodName)
            // Must backtrack past idx 0 (where CONST_STRING is 6 away > SkipUpTo(2)) and match starting at idx 4
            assertEquals(listOf(4, 6, 7), match.matchedInstructionIndices)
            assertEquals(4, match.instructionStartIndex)
            assertEquals(7, match.instructionEndIndex)
        }
    }

    @Test
    fun class_and_method_structure_must_all_agree() {
        DexFingerprintEngine(listOf(buildSampleDex())).use { engine ->
            val base = Fingerprint(
                superclass = "Ljava/lang/Object;",
                interfaces = listOf("Ljava/lang/Runnable;"),
                classAccessFlags = AccessFlags.PUBLIC.value,
                methodAccessFlags = AccessFlags.PUBLIC.value,
                literals = listOf(0x7f010001L),
            )
            assertEquals("La/b;", engine.findAllMatches(base).single().classDescriptor)
            assertNull(engine.findMatch(base.copy(superclass = "Landroid/app/Activity;")))
            assertNull(engine.findMatch(base.copy(interfaces = listOf("Ljava/io/Closeable;"))))
            assertNull(engine.findMatch(base.copy(classAccessFlags = AccessFlags.FINAL.value)))
            assertNull(engine.findMatch(base.copy(methodAccessFlags = AccessFlags.STATIC.value)))
            assertNull(engine.findMatch(base.copy(returnType = "V")))
            assertNull(engine.findMatch(base.copy(parameters = listOf("I"))))
            assertNull(engine.findMatch(base.copy(literals = listOf(0x7f010002L))))
        }
    }

    @Test
    fun stacked_skip_filters_without_a_match_finish_quickly() {
        val nops = List(400) { ImmutableInstruction10x(Opcode.NOP) } + ImmutableInstruction10x(Opcode.RETURN_VOID)
        val method = ImmutableMethod(
            "La/d;", "z", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(1, nops, null, null),
        )
        val dex = ImmutableDexFile(
            Opcodes.forApi(26),
            listOf(ImmutableClassDef("La/d;", 1, "Ljava/lang/Object;", null, null, null, null, listOf(method))),
        )
        val stacked = List(8) { listOf(InstructionFilter.SkipUpTo(40), InstructionFilter.Opcode("nop")) }.flatten()
        assertTimeoutPreemptively(Duration.ofSeconds(10)) {
            DexFingerprintEngine(listOf(dex)).use { engine ->
                assertNull(engine.findMatch(Fingerprint(opcodes = stacked + InstructionFilter.StringConst("absent"))))
            }
        }
    }
}
