package app.morph.patcher.audit

import java.nio.ByteBuffer
import java.nio.ByteOrder

internal data class ElfReport(
    val machine: Int,
    val needed: List<String>,
    val rpath: List<String>,
    val runpath: List<String>,
    /** Code the dynamic linker runs while loading the library. */
    val constructors: List<String>,
)

/**
 * Static reader for the load-time surface of a 64-bit little-endian shared object. It reads the
 * dynamic table the way the Android linker does and refuses anything it cannot read unambiguously.
 */
internal object ElfInspector {
    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2
    private const val SHT_DYNAMIC = 6
    private const val SHT_INIT_ARRAY = 14
    private const val SHT_PREINIT_ARRAY = 16

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_INIT = 12L
    private const val DT_RPATH = 15L
    private const val DT_INIT_ARRAYSZ = 27L
    private const val DT_RUNPATH = 29L
    private const val DT_PREINIT_ARRAYSZ = 33L

    private class Segment(val type: Int, val offset: Long, val vaddr: Long, val fileSize: Long)
    private class Section(val type: Int, val offset: Long, val size: Long)

    fun inspect(bytes: ByteArray): ElfReport {
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(bytes.size >= 64 && bytes.copyOf(4).contentEquals(byteArrayOf(0x7f, 0x45, 0x4c, 0x46))) {
            "not an ELF file"
        }
        require(bytes[4].toInt() == 2 && bytes[5].toInt() == 1) { "not a 64-bit little-endian ELF file" }
        require(buffer.getShort(16).toInt() == 3) { "not an ELF shared object" }

        fun range(offset: Long, size: Long): Int {
            require(offset >= 0 && size >= 0 && offset <= bytes.size && size <= bytes.size - offset) {
                "ELF structure points outside the file"
            }
            return offset.toInt()
        }

        fun table(offsetAt: Int, sizeAt: Int, countAt: Int, entrySize: Int): List<Int> {
            val offset = buffer.getLong(offsetAt)
            val count = buffer.getShort(countAt).toInt() and 0xffff
            require(count > 0 && buffer.getShort(sizeAt).toInt() == entrySize) { "missing or odd ELF header table" }
            val start = range(offset, count.toLong() * entrySize)
            return List(count) { start + it * entrySize }
        }

        val segments = table(32, 54, 56, 56).map {
            Segment(buffer.getInt(it), buffer.getLong(it + 8), buffer.getLong(it + 16), buffer.getLong(it + 32))
        }
        // Android refuses libraries without section headers, and tools read constructors from them.
        val sections = table(40, 58, 60, 64).map {
            Section(buffer.getInt(it + 4), buffer.getLong(it + 24), buffer.getLong(it + 32))
        }

        fun offsetOf(vaddr: Long, size: Long): Int {
            val load = segments.filter {
                it.type == PT_LOAD && vaddr >= it.vaddr && vaddr - it.vaddr < it.fileSize
            }.singleOrNull() ?: throw IllegalArgumentException("ELF address is not mapped by exactly one segment")
            require(size <= load.fileSize - (vaddr - load.vaddr)) { "ELF data crosses its segment" }
            return range(load.offset + (vaddr - load.vaddr), size)
        }

        val dynamic = segments.filter { it.type == PT_DYNAMIC }.singleOrNull()
            ?: throw IllegalArgumentException("ELF file needs exactly one dynamic segment")
        val dynamicStart = offsetOf(dynamic.vaddr, dynamic.fileSize)
        require(dynamicStart.toLong() == dynamic.offset) { "ELF dynamic segment disagrees with its load address" }
        require(sections.filter { it.type == SHT_DYNAMIC }.all { it.offset == dynamic.offset }) {
            "ELF dynamic section disagrees with the dynamic segment"
        }

        val entries = mutableListOf<Pair<Long, Long>>()
        var position = dynamicStart
        var terminated = false
        while (position + 16 <= dynamicStart + dynamic.fileSize) {
            val tag = buffer.getLong(position)
            if (tag == DT_NULL) {
                terminated = true
                break
            }
            entries += tag to buffer.getLong(position + 8)
            position += 16
        }
        require(terminated) { "ELF dynamic table has no terminator" }

        fun values(tag: Long) = entries.filter { it.first == tag }.map { it.second }
        val names = entries.filter { it.first == DT_NEEDED || it.first == DT_RPATH || it.first == DT_RUNPATH }
        val strings = if (names.isEmpty()) {
            emptyMap()
        } else {
            val address = values(DT_STRTAB).singleOrNull()
            val size = values(DT_STRSZ).singleOrNull()
            require(address != null && size != null) { "ELF dynamic string table is missing or repeated" }
            val start = offsetOf(address, size)
            names.map { it.second }.distinct().associateWith { index ->
                require(index >= 0 && index < size) { "ELF string index outside the string table" }
                var end = start + index.toInt()
                while (end < start + size && bytes[end].toInt() != 0) end++
                require(end < start + size) { "unterminated ELF string" }
                String(bytes, start + index.toInt(), end - start - index.toInt(), Charsets.UTF_8)
            }
        }
        fun named(tag: Long) = values(tag).map { strings.getValue(it) }

        val constructors = buildList {
            if (values(DT_INIT).isNotEmpty()) add("DT_INIT")
            val init = maxOf(
                values(DT_INIT_ARRAYSZ).maxOrNull() ?: 0,
                sections.filter { it.type == SHT_INIT_ARRAY }.sumOf { it.size },
            )
            if (init != 0L) add(".init_array ($init bytes)")
            val preinit = maxOf(
                values(DT_PREINIT_ARRAYSZ).maxOrNull() ?: 0,
                sections.filter { it.type == SHT_PREINIT_ARRAY }.sumOf { it.size },
            )
            if (preinit != 0L) add(".preinit_array ($preinit bytes)")
        }

        return ElfReport(
            machine = buffer.getShort(18).toInt() and 0xffff,
            needed = named(DT_NEEDED),
            rpath = named(DT_RPATH),
            runpath = named(DT_RUNPATH),
            constructors = constructors,
        )
    }
}
