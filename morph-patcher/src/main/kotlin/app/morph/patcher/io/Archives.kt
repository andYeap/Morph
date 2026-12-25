package app.morph.patcher.io

import java.io.InputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/** Konvensi ZIP dan DEX sisi Java yang dipakai bersama oleh engine. */
object Archives {
    /** `classes.dex`, `classes2.dex`, dan seterusnya. */
    val DEX_ENTRY = Regex("""^classes(\d*)\.dex$""")

    /** Nama DEX yang dimuat Android pada posisi [index], dihitung dari 0. */
    fun dexEntryName(index: Int): String = if (index == 0) "classes.dex" else "classes${index + 1}.dex"

    const val RUNTIME_EXTENSION_SUFFIX: String = ".mre"

    /** Membaca paling banyak [maxBytes], sehingga header yang berbohong tidak bisa memenuhi heap. */
    fun readBounded(input: InputStream, maxBytes: Long, label: String): ByteArray {
        val limit = maxBytes.coerceIn(0, Int.MAX_VALUE - 9L).toInt()
        val bytes = input.readNBytes(limit + 1)
        if (bytes.size > limit) throw SecurityException("$label exceeds its allowed size of $limit bytes")
        return bytes
    }

    /** Isi entri; ditolak bila mengembang melebihi ukuran yang dinyatakan atau [maxBytes]. */
    fun readEntry(zip: ZipFile, entry: ZipEntry, maxBytes: Long): ByteArray {
        val declared = entry.size.takeIf { it >= 0 } ?: maxBytes
        return zip.getInputStream(entry).use { readBounded(it, minOf(declared, maxBytes), "ZIP entry '${entry.name}'") }
    }

    /** Menyalin satu entri dengan nama, waktu, dan metode STORED atau DEFLATED yang sama. */
    fun copyEntry(source: ZipFile, entry: ZipEntry, out: ZipOutputStream) {
        val copy = ZipEntry(entry.name)
        copy.time = entry.time
        if (entry.method == ZipEntry.STORED) {
            copy.method = ZipEntry.STORED
            copy.size = entry.size
            copy.compressedSize = entry.compressedSize
            copy.crc = entry.crc
        } else {
            copy.method = ZipEntry.DEFLATED
        }
        out.putNextEntry(copy)
        if (!entry.isDirectory) source.getInputStream(entry).use { it.copyTo(out) }
        out.closeEntry()
    }

    fun writeStoredEntry(out: ZipOutputStream, name: String, bytes: ByteArray) {
        val entry = ZipEntry(name).apply {
            method = ZipEntry.STORED
            size = bytes.size.toLong()
            compressedSize = bytes.size.toLong()
            crc = CRC32().apply { update(bytes) }.value
            time = 0L
        }
        out.putNextEntry(entry)
        out.write(bytes)
        out.closeEntry()
    }

    fun writeDeflatedEntry(out: ZipOutputStream, name: String, bytes: ByteArray) {
        out.putNextEntry(ZipEntry(name).apply { method = ZipEntry.DEFLATED; time = 0L })
        out.write(bytes)
        out.closeEntry()
    }
}
