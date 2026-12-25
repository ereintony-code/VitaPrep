package com.vitaprep.app.crypto

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Primitivas criptográficas compartidas por PFS y SELF. */
internal object CryptoHelpers {
    fun aesCbc(key: ByteArray, iv: ByteArray, data: ByteArray, encrypt: Boolean): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    fun aesEcbDecrypt(key: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }

    fun aesEcbEncrypt(key: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }

    /** AES-128-CTR con contador de 128 bits big-endian (equivalente a
     *  PyCryptodome Counter.new(128, initial_value=int.from_bytes(iv, "big"))). */
    fun aesCtrDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun u8(b: ByteArray, o: Int): Int = b[o].toInt() and 0xFF
    fun u16(b: ByteArray, o: Int): Int = (u8(b, o) or (u8(b, o + 1) shl 8))
    fun u32(b: ByteArray, o: Int): Long =
        (u8(b, o).toLong() or (u8(b, o + 1).toLong() shl 8) or
         (u8(b, o + 2).toLong() shl 16) or (u8(b, o + 3).toLong() shl 24))
    fun u64(b: ByteArray, o: Int): Long =
        (u32(b, o) or (u32(b, o + 4) shl 32))

    fun slice(b: ByteArray, from: Int, to: Int): ByteArray =
        b.copyOfRange(from.coerceAtMost(b.size), to.coerceAtMost(b.size))

    fun ascii(b: ByteArray, from: Int, length: Int): String {
        val end = (from + length).coerceAtMost(b.size)
        var n = end
        while (n > from && b[n - 1] == 0.toByte()) n--
        return String(b, from, n - from, Charsets.US_ASCII)
    }

    fun hex(b: ByteArray): String = buildString(b.size * 2) {
        for (x in b) {
            append(Character.forDigit((x.toInt() ushr 4) and 0xF, 16))
            append(Character.forDigit(x.toInt() and 0xF, 16))
        }
    }
}
