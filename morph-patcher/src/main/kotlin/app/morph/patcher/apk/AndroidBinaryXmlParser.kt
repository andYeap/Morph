package app.morph.patcher.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class ApkManifestInfo(
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdkVersion: Int? = null,
    val targetSdkVersion: Int? = null,
)

/**
 * Minimal read-only parser for Android binary XML (`AndroidManifest.xml` AXML format)
 * to extract package identity, version, and SDK bounds without executing any code.
 */
object AndroidBinaryXmlParser {
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180

    private const val UTF8_FLAG = 1 shl 8
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11

    private const val ATTR_RES_VERSION_CODE = 0x0101021b
    private const val ATTR_RES_VERSION_NAME = 0x0101021c
    private const val ATTR_RES_MIN_SDK = 0x0101020c
    private const val ATTR_RES_TARGET_SDK = 0x01010270

    fun parseManifest(bytes: ByteArray): ApkManifestInfo {
        if (bytes.size < 8) {
            throw IllegalArgumentException("AndroidManifest.xml is too small (${bytes.size} bytes)")
        }

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.short.toInt() and 0xFFFF
        val rootHeaderSize = buf.short.toInt() and 0xFFFF
        val rootChunkSize = buf.int

        if (rootType != RES_XML_TYPE || rootHeaderSize < 8 || rootChunkSize > bytes.size) {
            throw IllegalArgumentException(
                "AndroidManifest.xml is not valid Android binary XML (type=0x${rootType.toString(16)})"
            )
        }

        var strings: List<String> = emptyList()
        var resourceIds: IntArray = IntArray(0)

        var packageName: String? = null
        var versionName: String? = null
        var versionCode: Long? = null
        var minSdkVersion: Int? = null
        var targetSdkVersion: Int? = null

        var offset = rootHeaderSize
        while (offset + 8 <= rootChunkSize) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val chunkHeaderSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || offset + chunkSize > rootChunkSize) {
                break
            }

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    strings = parseStringPool(bytes, offset, chunkSize)
                }

                RES_XML_RESOURCE_MAP_TYPE -> {
                    val count = (chunkSize - chunkHeaderSize) / 4
                    resourceIds = IntArray(count) { idx ->
                        buf.getInt(offset + chunkHeaderSize + idx * 4)
                    }
                }

                RES_XML_START_ELEMENT_TYPE -> {
                    if (offset + chunkHeaderSize + 20 <= offset + chunkSize) {
                        val extOffset = offset + chunkHeaderSize
                        val nameIdx = buf.getInt(extOffset + 4)
                        val attrStart = buf.getShort(extOffset + 8).toInt() and 0xFFFF
                        val attrSize = buf.getShort(extOffset + 10).toInt() and 0xFFFF
                        val attrCount = buf.getShort(extOffset + 12).toInt() and 0xFFFF
                        val tagName = strings.getOrNull(nameIdx)

                        if (tagName == "manifest" || tagName == "uses-sdk") {
                            val attrsBase = extOffset + attrStart
                            for (i in 0 until attrCount) {
                                val attrPos = attrsBase + i * attrSize
                                if (attrPos + 20 > offset + chunkSize) break

                                val attrNameIdx = buf.getInt(attrPos + 4)
                                val rawValIdx = buf.getInt(attrPos + 8)
                                val valueType = buf.get(attrPos + 15).toInt() and 0xFF
                                val valueData = buf.getInt(attrPos + 16)

                                val attrName = strings.getOrNull(attrNameIdx)
                                val attrResId = resourceIds.getOrNull(attrNameIdx) ?: 0

                                fun resolveStringValue(): String? = when {
                                    rawValIdx >= 0 -> strings.getOrNull(rawValIdx)
                                    valueType == TYPE_STRING -> strings.getOrNull(valueData)
                                    valueType == TYPE_INT_DEC || valueType == TYPE_INT_HEX -> valueData.toString()
                                    else -> null
                                }

                                fun resolveIntValue(): Int? = when (valueType) {
                                    TYPE_INT_DEC, TYPE_INT_HEX -> valueData
                                    TYPE_STRING -> strings.getOrNull(valueData)?.toIntOrNull()
                                    else -> null
                                }

                                if (tagName == "manifest") {
                                    when {
                                        attrName == "package" -> packageName = resolveStringValue()
                                        attrName == "versionName" || attrResId == ATTR_RES_VERSION_NAME ->
                                            versionName = resolveStringValue()
                                        attrName == "versionCode" || attrResId == ATTR_RES_VERSION_CODE ->
                                            versionCode = resolveIntValue()?.toLong()
                                    }
                                } else if (tagName == "uses-sdk") {
                                    when {
                                        attrName == "minSdkVersion" || attrResId == ATTR_RES_MIN_SDK ->
                                            minSdkVersion = resolveIntValue()
                                        attrName == "targetSdkVersion" || attrResId == ATTR_RES_TARGET_SDK ->
                                            targetSdkVersion = resolveIntValue()
                                    }
                                }
                            }
                        }
                    }
                }
            }

            offset += chunkSize
        }

        return ApkManifestInfo(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdkVersion = minSdkVersion,
            targetSdkVersion = targetSdkVersion,
        )
    }

    private fun parseStringPool(bytes: ByteArray, chunkOffset: Int, chunkSize: Int): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val headerSize = buf.getShort(chunkOffset + 2).toInt() and 0xFFFF
        val stringCount = buf.getInt(chunkOffset + 8)
        val flags = buf.getInt(chunkOffset + 16)
        val stringsStart = buf.getInt(chunkOffset + 20)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        if (stringCount <= 0) return emptyList()

        val offsetsBase = chunkOffset + headerSize
        val dataBase = chunkOffset + stringsStart
        val chunkEnd = chunkOffset + chunkSize
        val result = ArrayList<String>(stringCount)

        for (i in 0 until stringCount) {
            val relOffset = buf.getInt(offsetsBase + i * 4)
            val strPos = dataBase + relOffset
            if (strPos < dataBase || strPos >= chunkEnd) {
                result.add("")
                continue
            }

            if (isUtf8) {
                var p = strPos
                // Skip UTF-16 char length (1 or 2 bytes)
                val first = bytes[p++].toInt() and 0xFF
                if ((first and 0x80) != 0 && p < chunkEnd) p++
                // Read UTF-8 byte length (1 or 2 bytes)
                if (p >= chunkEnd) {
                    result.add("")
                    continue
                }
                var byteLen = bytes[p++].toInt() and 0xFF
                if ((byteLen and 0x80) != 0 && p < chunkEnd) {
                    byteLen = ((byteLen and 0x7F) shl 8) or (bytes[p++].toInt() and 0xFF)
                }
                val end = (p + byteLen).coerceAtMost(chunkEnd)
                result.add(String(bytes, p, end - p, StandardCharsets.UTF_8))
            } else {
                var p = strPos
                if (p + 2 > chunkEnd) {
                    result.add("")
                    continue
                }
                var charLen = buf.getShort(p).toInt() and 0xFFFF
                p += 2
                if ((charLen and 0x8000) != 0 && p + 2 <= chunkEnd) {
                    val low = buf.getShort(p).toInt() and 0xFFFF
                    charLen = ((charLen and 0x7FFF) shl 16) or low
                    p += 2
                }
                val byteLen = charLen * 2
                val end = (p + byteLen).coerceAtMost(chunkEnd)
                result.add(String(bytes, p, end - p, StandardCharsets.UTF_16LE))
            }
        }
        return result
    }
}
