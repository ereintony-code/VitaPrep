package com.vitaprep.app.crypto

import com.vitaprep.app.crypto.CryptoHelpers.ascii
import com.vitaprep.app.crypto.CryptoHelpers.slice

/** Licencia SceNpDrmLicense (work.bin / .rif), 512 bytes. */
data class RifInfo(
    val contentId: String,
    val titleId: String,
    val klicensee: ByteArray,
    val aid: Long,
    val startTime: Long,
    val expirationTime: Long,
)

object Rif {
    const val SIZE = 512

    fun parse(rif: ByteArray): RifInfo {
        require(rif.size == SIZE) { "El RIF tiene ${rif.size} bytes, se esperaban $SIZE" }
        val aid = CryptoHelpers.u64(rif, 8)
        val contentId = ascii(rif, 16, 0x30)
        val klicensee = slice(rif, 80, 96)
        val startTime = CryptoHelpers.u64(rif, 96)
        val expirationTime = CryptoHelpers.u64(rif, 104)
        return RifInfo(
            contentId = contentId,
            titleId = contentId.substring(7, minOf(16, contentId.length)),
            klicensee = klicensee,
            aid = aid,
            startTime = startTime,
            expirationTime = expirationTime,
        )
    }
}
