package app.morph.nativecore

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class NativeCoreTest {
    @Test
    fun `loads 64-bit native core over JNI and reports version and ABI`() {
        val info = NativeCore.probe()

        assertEquals("0.1.0", info.version)
        assertTrue(info.is64Bit, "Native Core must run on a 64-bit ABI")
        assertTrue(
            info.abi in setOf("x86_64", "arm64-v8a", "aarch64"),
            "Unexpected Native Core ABI: ${info.abi}"
        )
        assertNotNull(info.libraryPath)
    }
}
