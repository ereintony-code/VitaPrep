package com.vitaprep.app.crypto

/**
 * Claves públicas de licencia de títulos retail, indexadas por Title ID.
 * Se usan únicamente como ayuda cuando la copia no incluye work.bin/license.rif.
 * El usuario siempre puede introducir o overrides la clave manualmente.
 */
object TitleKeys {
    private val PUBLIC_RETAIL_KLICENSEE = mapOf(
        "PCSE00764" to "d0b7a2fbd663fdbf3cff48d976b82cf7",
    )

    fun hexFor(titleId: String): String? = PUBLIC_RETAIL_KLICENSEE[titleId.uppercase()]

    fun forTitle(titleId: String): ByteArray? =
        hexFor(titleId)?.let { VitaDecryptor.klicenseeFromHex(it) }
}
