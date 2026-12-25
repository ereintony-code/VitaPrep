package com.vitaprep.app.crypto

import com.vitaprep.app.crypto.CryptoHelpers.slice
import com.vitaprep.app.crypto.CryptoHelpers.u16
import com.vitaprep.app.crypto.CryptoHelpers.u32

/** Lector mínimo de param.sfo (TITLE_ID, APP_VER, CONTENT_ID, TITLE). */
object Sfo {
    data class Info(val titleId: String = "", val version: String = "", val contentId: String = "", val title: String = "")

    fun parse(data: ByteArray): Info {
        if (data.size < 20 || slice(data, 0, 4) != byteArrayOf(0, 'P'.code.toByte(), 'S'.code.toByte(), 'F'.code.toByte()))
            return Info()
        val keyTable = u32(data, 8).toInt()
        val dataTable = u32(data, 12).toInt()
        val count = u32(data, 16).toInt().coerceAtMost(256)
        val map = mutableMapOf<String, String>()
        for (i in 0 until count) {
            val e = 20 + i * 16
            if (e + 16 > data.size) break
            val keyOff = u16(data, e)
            val size = u32(data, e + 8).toInt()
            val off = u32(data, e + 12).toInt()
            var kEnd = keyOff
            while (kEnd < data.size && data[kEnd] != 0.toByte()) kEnd++
            val key = String(slice(data, keyTable + keyOff, kEnd), Charsets.US_ASCII)
            val end = minOf(dataTable + off + size, data.size)
            val raw = slice(data, dataTable + off, end)
            val value = if (raw.isNotEmpty() && raw.last() == 0.toByte())
                String(raw, 0, raw.size - 1, Charsets.UTF_8)
            else String(raw, Charsets.UTF_8)
            map[key] = value
        }
        return Info(
            titleId = map["TITLE_ID"] ?: "",
            version = map["APP_VER"] ?: "",
            contentId = map["CONTENT_ID"] ?: "",
            title = map["TITLE"] ?: "",
        )
    }
}
