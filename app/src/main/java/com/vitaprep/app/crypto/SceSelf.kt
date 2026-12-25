package com.vitaprep.app.crypto

import com.vitaprep.app.crypto.CryptoHelpers.aesCbc
import com.vitaprep.app.crypto.CryptoHelpers.aesCtrDecrypt
import com.vitaprep.app.crypto.CryptoHelpers.sha256
import com.vitaprep.app.crypto.CryptoHelpers.slice
import com.vitaprep.app.crypto.CryptoHelpers.u16
import com.vitaprep.app.crypto.CryptoHelpers.u32
import com.vitaprep.app.crypto.CryptoHelpers.u64
import com.vitaprep.app.crypto.SceKeys.ControlType
import com.vitaprep.app.crypto.SceKeys.EncryptionType
import com.vitaprep.app.crypto.SceKeys.KeyType
import com.vitaprep.app.crypto.SceKeys.SceType
import com.vitaprep.app.crypto.SceKeys.SecureBool
import com.vitaprep.app.crypto.SceKeys.SelfType
import java.io.ByteArrayInputStream
import java.util.zip.InflaterInputStream

/** Port de decrypt/vitadecrypt/sce_self.py: SCE SELF (NPDRM o sistema) -> ELF plano. */
object SceSelf {
    private val ELF_MAGIC = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    private val ZERO8 = ByteArray(8)

    private data class Segment(
        val offset: Long, val idx: Int, val size: Long, val compressed: Boolean,
        val key: ByteArray, val iv: ByteArray,
    )

    class SelfFormatError(message: String) : Exception(message)

    private fun readControlInfo(data: ByteArray, off0: Int, length: Int): Pair<ByteArray?, Int> {
        var expected: ByteArray? = null
        var npdrmType = 0
        var off = off0
        val end = (off0.toLong() + length.toLong()).coerceAtMost(data.size.toLong()).toInt()
        while (off < end) {
            val ctype = u32(data, off).toInt()
            val csize = u32(data, off + 4).toInt()
            val more = u64(data, off + 8)
            val body = off + 16
            if (ctype == ControlType.DIGEST_SHA256 && csize >= 16 + 52) {
                expected = slice(data, body + 20, body + 52)
            } else if (ctype == ControlType.NPDRM_VITA && csize >= 16 + 12) {
                npdrmType = u32(data, body + 8).toInt()
            }
            if (more == 0L || csize == 0) break
            off += csize
        }
        return expected to npdrmType
    }

    private fun getSegments(
        data: ByteArray, headerLength: Int, metadataOffset: Int,
        keyRev: Int, sysver: Long, selfType: Int, klicensee: ByteArray?,
    ): List<Segment> {
        val body = slice(data, metadataOffset + 48, headerLength)
        val meta = SceKeys.get(KeyType.METADATA, SceType.SELF, sysver, keyRev, selfType)
        var infoCt = slice(body, 0, 64)

        if (selfType == SelfType.APP) {
            if (klicensee == null || klicensee.size != 16)
                throw SelfFormatError("Este SELF es NPDRM (APP): se requiere klicensee de 16 bytes")
            val npdrmRev = if (keyRev < 2) 0 else 1
            val npdrm = SceKeys.get(KeyType.NPDRM, SceType.SELF, sysver, npdrmRev, SelfType.APP)
            val titleKey = aesCbc(npdrm.key, npdrm.iv, klicensee, false)
            infoCt = aesCbc(titleKey, npdrm.iv, infoCt, false)
        }

        val infoPt = aesCbc(meta.key, meta.iv, infoCt, false)
        val segKey = slice(infoPt, 0, 16)
        val segIv = slice(infoPt, 32, 48)
        for (p in listOf(16, 24, 48, 56)) {
            if (!slice(infoPt, p, p + 8).contentEquals(ZERO8))
                throw SelfFormatError("Relleno de metadatos no nulo: clave/klicensee incorrecto")
        }

        val rest = aesCbc(segKey, segIv, slice(body, 64, body.size), false)
        val sectionCount = u32(rest, 12).toInt()
        val keyCount = u32(rest, 16).toInt()
        val secStart = 32
        val vaultStart = secStart + sectionCount * 48
        val vault = (0 until keyCount).map { i ->
            slice(rest, vaultStart + 16 * i, vaultStart + 16 * (i + 1))
        }

        val segs = mutableListOf<Segment>()
        for (i in 0 until sectionCount) {
            val p = secStart + i * 48
            val off = u64(rest, p)
            val size = u64(rest, p + 8)
            val segIdx = u32(rest, p + 20).toInt()
            val encryption = u32(rest, p + 32).toInt()
            val keyIdx = u32(rest, p + 36).toInt()
            val ivIdx = u32(rest, p + 40).toInt()
            val compression = u32(rest, p + 44).toInt()
            if (encryption == EncryptionType.AES128CTR) {
                segs.add(Segment(off, segIdx, size, compression == 2, vault[keyIdx], vault[ivIdx]))
            }
        }
        return segs
    }

    fun decrypt(data: ByteArray, klicensee: ByteArray? = null, verifyDigest: Boolean = true): ByteArray {
        if (data.size < 32 || !slice(data, 0, 4).contentEquals(byteArrayOf('S'.code.toByte(), 'C'.code.toByte(), 'E'.code.toByte(), 0)))
            throw SelfFormatError("No es un archivo SCE (magic incorrecto)")

        val version = u32(data, 4).toInt()
        if (version != 3) throw SelfFormatError("Versión de cabecera SCE no soportada: $version")
        val keyRev = CryptoHelpers.u8(data, 9)
        val sceType = u16(data, 10)
        if (sceType != SceType.SELF) throw SelfFormatError("sce_type=$sceType no es SELF")

        val metadataOffset = u32(data, 12).toInt()
        val headerLength = u64(data, 16).toInt()
        val elfFilesize = u64(data, 24).toInt()

        val appinfoOffset = u64(data, 32 + 24).toInt()
        val elfOffset = u32(data, 32 + 32).toInt()
        val phdrOffset = u64(data, 32 + 40).toInt()
        val segInfoOffset = u64(data, 32 + 56).toInt()
        val ctrlInfoOffset = u64(data, 32 + 72).toInt()
        val ctrlInfoLength = u64(data, 32 + 80).toInt()

        val selfType = u32(data, appinfoOffset + 12).toInt()
        val sysver = u64(data, appinfoOffset + 16)

        val (expectedDigest, _) = readControlInfo(data, ctrlInfoOffset, ctrlInfoLength)

        val elfHdr = slice(data, elfOffset, elfOffset + 52)
        if (!slice(elfHdr, 0, 4).contentEquals(ELF_MAGIC))
            throw SelfFormatError("Cabecera ELF incrustada inválida")
        val ePhoff = u32(elfHdr, 0x1C).toInt()
        val ePhentsize = u16(elfHdr, 0x2A)
        val ePhnum = u16(elfHdr, 0x2C)
        if (ePhentsize != 32) throw SelfFormatError("e_phentsize inesperado: $ePhentsize")

        val phdrs = (0 until ePhnum).map { i ->
            val p = phdrOffset + i * 32
            val type = u32(data, p)
            val offset = u32(data, p + 4)
            val filesz = u32(data, p + 16)
            Triple(type, offset, filesz)
        }
        val segInfos = (0 until ePhnum).map { i ->
            val p = segInfoOffset + i * 32
            val sOff = u64(data, p)
            val sSize = u64(data, p + 8)
            val sComp = u32(data, p + 16).toInt()
            val sPlain = u32(data, p + 24).toInt()
            Quad(sOff, sSize, sComp, sPlain)
        }
        val anyEncrypted = segInfos.any { it.d == SecureBool.NO }
        val segs = if (anyEncrypted)
            getSegments(data, headerLength, metadataOffset, keyRev, sysver, selfType, klicensee)
        else emptyList()
        if (segs.isNotEmpty() && segs.size != ePhnum)
            throw SelfFormatError("Los metadatos describen ${segs.size} segmentos cifrados pero hay $ePhnum cabeceras")

        val out = ByteArray(elfFilesize)
        System.arraycopy(elfHdr, 0, out, 0, 52)
        System.arraycopy(data, phdrOffset, out, ePhoff, ePhnum * 32)

        for (i in 0 until ePhnum) {
            val idx = if (segs.isNotEmpty()) segs[i].idx else i
            val (_, pOffset, pFileszReal) = phdrs[idx]
            if (pFileszReal == 0L) continue
            val sInfo = segInfos[idx]
            var raw = slice(data, sInfo.a.toInt(), (sInfo.a + sInfo.b).toInt())
            if (sInfo.d == SecureBool.NO) {
                val seg = segs[i]
                raw = aesCtrDecrypt(seg.key, seg.iv, raw)
            }
            if (sInfo.c == SecureBool.YES) {
                raw = InflaterInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
            }
            if (raw.size.toLong() != pFileszReal)
                throw SelfFormatError("Segmento $idx: tamaño ${raw.size} != p_filesz $pFileszReal")
            System.arraycopy(raw, 0, out, pOffset.toInt(), raw.size)
        }

        if (verifyDigest && expectedDigest != null) {
            val got = sha256(out)
            if (!got.contentEquals(expectedDigest))
                throw SelfFormatError("SHA-256 del ELF no coincide con el incrustado (clave incorrecta o SELF no soportado)")
        }
        return out
    }

    private data class Quad(val a: Long, val b: Long, val c: Int, val d: Int)
}
