package com.vitaprep.app.crypto

import com.vitaprep.app.crypto.CryptoHelpers.aesCbc
import com.vitaprep.app.crypto.CryptoHelpers.aesEcbDecrypt
import com.vitaprep.app.crypto.CryptoHelpers.aesEcbEncrypt
import com.vitaprep.app.crypto.CryptoHelpers.hmacSha1
import com.vitaprep.app.crypto.CryptoHelpers.slice
import com.vitaprep.app.crypto.CryptoHelpers.u16
import com.vitaprep.app.crypto.CryptoHelpers.u32
import com.vitaprep.app.crypto.CryptoHelpers.u64
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * Port de decrypt/vitadecrypt/pfs.py: descifra una carpeta protegida por PFS
 * (sce_pfs/files.db + sce_pfs/unicv.db + ficheros cifrados) usando el klicensee.
 * Los ficheros de contenido se procesan por sectores en streaming para no
 * cargar archivos de varios GB en memoria.
 */
object Pfs {
    private val HMAC_KEY0 = "E462258B1F3121560745DB62B1436723D2BF80FE".hex()
    private val HMAC_KEY1 = "AFE656BB3C17256A3C809F6E9BF19FDD5A388543".hex()
    private val IV0 = "74D20CC39881C213EE770B1010E4BEA7".hex()
    private val CONTRACT_KEY0 = "E12213B48016B0E99AB81F8EC02AD4A2".hex()

    private const val PAGE_SIZE = 0x400
    private const val FILE_SECTOR_SIZE = 0x8000
    private const val SIG_SIZE = 0x14
    private const val MAX_FILES_IN_BLOCK = 9
    private const val BLOCK_HDR_SIZE = 16
    private const val FILE_HDR_SIZE = 72
    private const val FILE_INFO_SIZE = 16
    private const val HASHES_OFFSET = BLOCK_HDR_SIZE + MAX_FILES_IN_BLOCK * FILE_HDR_SIZE +
            (MAX_FILES_IN_BLOCK + 1) * FILE_INFO_SIZE // 824

    private const val ATTR_RO = 0x0001
    private const val ATTR_SYS1 = 0x0002
    private const val ATTR_SYS2 = 0x0004
    private const val ATTR_NENC = 0x4000
    private const val ATTR_DIR = 0x8000

    private const val FT_NORMAL_FILE = ATTR_RO
    private const val FT_NORMAL_DIR = ATTR_DIR
    private const val FT_SYS_DIR = ATTR_DIR or ATTR_SYS1 or ATTR_SYS2
    private const val FT_UNENC_SYS_RW = ATTR_NENC or ATTR_SYS1 or ATTR_SYS2
    private const val FT_UNENC_SYS_RO = ATTR_NENC or ATTR_SYS1 or ATTR_SYS2 or ATTR_RO
    private const val FT_ENC_SYS_RO = ATTR_SYS1 or ATTR_SYS2 or ATTR_RO
    private const val FT_ENC_SYS_RW = ATTR_SYS1 or ATTR_SYS2
    private const val FT_ACID_DIR = ATTR_DIR or 0x1000 or ATTR_SYS2

    class PfsError(message: String) : Exception(message)

    data class Entry(val path: String, val type: Int, val size: Long, val idx: Int)

    data class FilesDbHeader(
        val version: Int, val imageSpec: Int, val filesSalt: Long,
        val rootIcvPageNumber: Int, val rootIcv: ByteArray, val headerIcv: ByteArray,
    )

    data class Block(
        val page: Int, val parentPageNumber: Int, val type: Int, val nFiles: Int,
        val files: List<Pair<Int, String>>,
        val infos: List<Triple<Int, Int, Long>>,
        val hashes: List<ByteArray>,
    )

    data class UnicvTable(
        val icvSalt: Int, val version: Int, val fileSectorSize: Int,
        val dbseed: ByteArray?, val numSectors: Int, val signatures: List<ByteArray>,
    )

    data class Result(val decrypted: Int, val copied: Int, val empty: Int, val dirs: Int)

    private fun String.hex(): ByteArray = SceKeys.hex(this)

    private fun isDir(t: Int) = t == FT_NORMAL_DIR || t == FT_SYS_DIR || t == FT_ACID_DIR
    fun isEncrypted(t: Int) = t == FT_ENC_SYS_RW || t == FT_ENC_SYS_RO || t == FT_NORMAL_FILE
    fun isUnencrypted(t: Int) = t == FT_UNENC_SYS_RW || t == FT_UNENC_SYS_RO

    fun f00dUnwrap(key16: ByteArray): ByteArray = aesEcbDecrypt(CONTRACT_KEY0, key16)

    /** AES-128-CBC con ciphertext stealing para el último bloque parcial. */
    private fun cbcCts(drvKey: ByteArray, iv: ByteArray, data: ByteArray, encrypt: Boolean): ByteArray {
        val sizeBlock = data.size and 0xF.inv()
        val tail = data.size and 0xF
        val out = ByteArray(data.size)
        var chainIv = iv
        if (sizeBlock > 0) {
            val block = aesCbc(drvKey, chainIv, slice(data, 0, sizeBlock), encrypt)
            System.arraycopy(block, 0, out, 0, sizeBlock)
            chainIv = if (encrypt) slice(block, sizeBlock - 16, sizeBlock)
                      else slice(data, sizeBlock - 16, sizeBlock)
        }
        if (tail > 0) {
            val mask = aesEcbEncrypt(drvKey, chainIv)
            for (i in 0 until tail) out[sizeBlock + i] = (data[sizeBlock + i].toInt() xor mask[i].toInt()).toByte()
        }
        return out
    }

    private fun genSecretCombo(filesSalt: Long, icvSalt: Int): ByteArray {
        val msg = if (filesSalt == 0L) le32(icvSalt.toLong()) else le32(filesSalt) + le32(icvSalt.toLong())
        return hmacSha1(HMAC_KEY1, msg)
    }

    fun deriveSecret(klicensee: ByteArray, filesSalt: Long, icvSalt: Int): ByteArray {
        val combo = genSecretCombo(filesSalt, icvSalt)
        return cbcCts(f00dUnwrap(klicensee), IV0, combo, true)
    }

    fun deriveFileKeys(klicensee: ByteArray, filesSalt: Long, icvSalt: Int, dbseed: ByteArray?): Pair<ByteArray, ByteArray> {
        val tweakKey = if (dbseed != null) {
            hmacSha1(HMAC_KEY0, dbseed).copyOfRange(0, 0x10)
        } else {
            val msg = if (filesSalt == 0L) le32(icvSalt.toLong()) else le32(filesSalt) + le32(icvSalt.toLong())
            hmacSha1(HMAC_KEY0, msg).copyOfRange(0, 0x10)
        }
        return klicensee to tweakKey
    }

    private fun le32(v: Long): ByteArray = byteArrayOf(
        (v and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte(),
        ((v ushr 16) and 0xFF).toByte(), ((v ushr 24) and 0xFF).toByte(),
    )

    private fun orderMaxAvail(pageSize: Int): Int {
        fun nodeSize(index: Int) = 0x6C * index - 0x38
        var index = 1
        while (pageSize > nodeSize(index)) index++
        if (pageSize < nodeSize(index)) index--
        return index
    }

    fun nodeIcv(secret: ByteArray, version: Int, order: Int, block: Block?, page: ByteArray): ByteArray {
        if (version == 5) {
            val dataSize = 0x6C * order - 0x3C
            return hmacSha1(secret, slice(page, 4, 4 + dataSize))
        }
        val b = block ?: throw IllegalArgumentException("block requerido")
        val nEntries = b.nFiles + if (b.type > 0) 1 else 0
        var icv = ByteArray(20)
        for (i in 0 until nEntries) {
            val slot = slice(page, HASHES_OFFSET + i * SIG_SIZE, HASHES_OFFSET + (i + 1) * SIG_SIZE)
            icv = hmacSha1(secret, icv + slot)
        }
        return icv
    }

    private fun off2page(offset: Int): Int = (offset - PAGE_SIZE) / PAGE_SIZE

    fun rebuildPageBytes(block: Block): ByteArray {
        val buf = ByteArray(PAGE_SIZE)
        le32(block.parentPageNumber.toLong()).copyInto(buf, 0)
        le32(block.type.toLong()).copyInto(buf, 4)
        le32(block.nFiles.toLong()).copyInto(buf, 8)
        var off = BLOCK_HDR_SIZE
        for ((idx, name) in block.files) {
            le32(idx.toLong()).copyInto(buf, off)
            val nb = name.toByteArray(Charsets.UTF_8)
            nb.copyInto(buf, off + 4, 0, minOf(nb.size, 68))
            off += FILE_HDR_SIZE
        }
        off = BLOCK_HDR_SIZE + MAX_FILES_IN_BLOCK * FILE_HDR_SIZE
        for ((idx, ftype, size) in block.infos) {
            le32(idx.toLong()).copyInto(buf, off)
            le32(ftype.toLong()).copyInto(buf, off + 4)
            le32(size).copyInto(buf, off + 8)
            off += FILE_INFO_SIZE
        }
        for (i in block.hashes.indices) {
            block.hashes[i].copyInto(buf, HASHES_OFFSET + i * SIG_SIZE)
        }
        return buf
    }

    fun parseFilesDbBlocks(data: ByteArray, header: FilesDbHeader, secret: ByteArray): List<Block> {
        val order = orderMaxAvail(PAGE_SIZE)
        val blocks = mutableMapOf<Int, Block>()
        var pos = PAGE_SIZE
        while (pos < data.size) {
            val page = slice(data, pos, pos + PAGE_SIZE)
            if (page.size != PAGE_SIZE) throw PfsError("files.db: página final truncada")
            val parent = u32(page, 0).toInt()
            val btype = u32(page, 4).toInt()
            val nFiles = u32(page, 8).toInt()
            val padding = u32(page, 12).toInt()
            if (btype != 0 && btype != 1) throw PfsError("files.db: tipo de bloque inválido $btype")
            if (padding != 0) throw PfsError("files.db: relleno de bloque no nulo")
            if (nFiles > MAX_FILES_IN_BLOCK) throw PfsError("files.db: nFiles=$nFiles excede $MAX_FILES_IN_BLOCK")

            val files = mutableListOf<Pair<Int, String>>()
            var off = BLOCK_HDR_SIZE
            for (i in 0 until nFiles) {
                val idx = u32(page, off).toInt()
                val nameBytes = slice(page, off + 4, off + FILE_HDR_SIZE)
                val z = nameBytes.indexOf(0.toByte())
                val name = String(nameBytes, 0, if (z >= 0) z else nameBytes.size, Charsets.UTF_8)
                files.add(idx to name)
                off += FILE_HDR_SIZE
            }
            val unused = slice(page, off, off + (MAX_FILES_IN_BLOCK - nFiles) * FILE_HDR_SIZE)
            if (unused.any { it != 0.toByte() }) throw PfsError("files.db: relleno de cabeceras no nulo")

            val infos = mutableListOf<Triple<Int, Int, Long>>()
            off = BLOCK_HDR_SIZE + MAX_FILES_IN_BLOCK * FILE_HDR_SIZE
            for (i in 0..MAX_FILES_IN_BLOCK) {
                val idx = u32(page, off).toInt()
                val ftype = u16(page, off + 4)
                val pad0 = u16(page, off + 6)
                val size = u32(page, off + 8)
                val pad1 = u32(page, off + 12)
                if (pad0 != 0 || pad1 != 0L) throw PfsError("files.db: relleno de info no nulo")
                infos.add(Triple(idx, ftype, size))
                off += FILE_INFO_SIZE
            }
            val hashes = (0..MAX_FILES_IN_BLOCK).map { i ->
                slice(page, HASHES_OFFSET + i * SIG_SIZE, HASHES_OFFSET + (i + 1) * SIG_SIZE)
            }
            blocks[off2page(pos)] = Block(off2page(pos), parent, btype, nFiles, files, infos, hashes)
            pos += PAGE_SIZE
        }

        fun blockIcv(b: Block): ByteArray =
            nodeIcv(secret, header.version, order,
                Block(b.page, b.parentPageNumber, b.type, b.nFiles, b.files, b.infos, b.hashes),
                rebuildPageBytes(b))

        val byParent = blocks.values.groupBy { it.parentPageNumber }
        fun walk(page: Int) {
            val block = blocks[page] ?: throw PfsError("files.db: página padre inexistente $page")
            for (child in byParent[page].orEmpty()) {
                val childIcv = blockIcv(child)
                val nSlots = block.nFiles + if (block.type > 0) 1 else 0
                if (block.hashes.take(nSlots).none { it.contentEquals(childIcv) })
                    throw PfsError("files.db: desajuste del árbol de hash en página ${child.page} (klicensee incorrecto o volcado dañado)")
                walk(child.page)
            }
        }
        walk(header.rootIcvPageNumber)
        return blocks.values.toList()
    }

    internal fun parseFilesDb(data: ByteArray, klicensee: ByteArray): Pair<FilesDbHeader, List<Entry>> {
        if (data.size < PAGE_SIZE) throw PfsError("files.db más corto que una página")
        val magic = String(slice(data, 0, 8), Charsets.US_ASCII)
        if (magic != "SCENGPFS") throw PfsError("files.db: magic inválido ($magic)")
        val version = u32(data, 8).toInt()
        val imageSpec = u16(data, 12)
        val keyId = u16(data, 14)
        val pageSize = u32(data, 16).toInt()
        val btOrder = u32(data, 20).toInt()
        val rootIcvPage = u32(data, 24).toInt()
        val filesSalt = u32(data, 28)
        val unk6 = u64(data, 32)
        val tailSize = u64(data, 40)
        val rootIcv = slice(data, 56, 76)
        val headerIcv = slice(data, 76, 96)
        if (version !in listOf(3, 4, 5)) throw PfsError("files.db: versión inesperada $version")
        if (imageSpec != 1 && imageSpec != 4) throw PfsError("files.db: image_spec no soportado $imageSpec")
        if (keyId != 0) throw PfsError("files.db: key_id inesperado")
        if (pageSize != PAGE_SIZE || btOrder != 0xA) throw PfsError("files.db: tamaño de página/orden inesperado")
        if (unk6 != -1L) throw PfsError("files.db: campo de cabecera inesperado")
        if (slice(data, 608, 1024).any { it != 0.toByte() }) throw PfsError("files.db: relleno de cabecera no nulo")
        if (tailSize != data.size.toLong() - PAGE_SIZE) throw PfsError("files.db: tailSize no coincide")

        val header = FilesDbHeader(version, imageSpec, filesSalt, rootIcvPage, rootIcv, headerIcv)
        val secret = deriveSecret(klicensee, filesSalt, 0)

        val sigBuf = slice(data, 0, 0x160).copyOf()
        ByteArray(20).copyInto(sigBuf, 76)
        ByteArray(256).copyInto(sigBuf, 96)
        if (!hmacSha1(secret, sigBuf).contentEquals(headerIcv))
            throw PfsError("files.db: firma de cabecera inválida (klicensee incorrecto)")

        val blocks = parseFilesDbBlocks(data, header, secret)
        val root = blocks.firstOrNull { it.page == rootIcvPage }
            ?: throw PfsError("files.db: root_icv_page_number no apunta a un bloque")
        val rootCalc = nodeIcv(secret, version, orderMaxAvail(PAGE_SIZE), root, rebuildPageBytes(root))
        if (!rootCalc.contentEquals(rootIcv)) throw PfsError("files.db: ICV raíz inválido")

        val hasChildren = blocks.map { it.parentPageNumber }.toSet()
        val flat = mutableMapOf<Int, Quad4>()
        for (b in blocks) {
            if (b.page in hasChildren) continue
            for (i in 0 until b.nFiles) {
                val (parentIdx, name) = b.files[i]
                val (idx, ftype, size) = b.infos[i]
                if (idx == -1) continue
                flat[idx] = Quad4(parentIdx, name, ftype, size)
            }
        }
        fun fullPath(idx0: Int): String {
            val parts = mutableListOf<String>()
            var cur = idx0
            val seen = mutableSetOf<Int>()
            while (cur != 0) {
                if (!seen.add(cur)) throw PfsError("files.db: cadena de padres cíclica")
                val q = flat[cur] ?: throw PfsError("files.db: índice de directorio faltante $cur")
                parts.add(q.name)
                cur = q.parent
            }
            return parts.reversed().joinToString("/")
        }
        val entries = flat.map { (idx, q) -> Entry(fullPath(idx), q.type, q.size, idx) }
        return header to entries
    }

    private data class Quad4(val parent: Int, val name: String, val type: Int, val size: Long)

    internal fun parseUnicvDb(data: ByteArray): List<UnicvTable> {
        if (data.size < PAGE_SIZE) throw PfsError("unicv.db más corto que una página")
        val magic = String(slice(data, 0, 8), Charsets.US_ASCII)
        if (magic != "SCEIRODB") throw PfsError("unicv.db: magic inválido")
        val blockSize = u32(data, 12).toInt()
        val unk2 = u32(data, 16)
        val unk3 = u32(data, 20)
        val dataSize = u64(data, 24)
        if (blockSize != PAGE_SIZE || unk2 != 0xFFFFFFFFL || unk3 != 0xFFFFFFFFL)
            throw PfsError("unicv.db: cabecera inesperada")
        if (data.size.toLong() != dataSize + blockSize) throw PfsError("unicv.db: dataSize no coincide")
        if (dataSize % PAGE_SIZE != 0L) throw PfsError("unicv.db: región de datos no alineada")

        val binTreeMax = (PAGE_SIZE - 16) / SIG_SIZE // 50
        val tables = mutableListOf<UnicvTable>()
        var pos = PAGE_SIZE
        while (pos < data.size) {
            val page = slice(data, pos, pos + PAGE_SIZE)
            if (page.all { it == 0.toByte() }) { pos += PAGE_SIZE; continue }
            val magic8 = String(slice(page, 0, 8), Charsets.US_ASCII)
            if (magic8 != "SCEIFTBL") throw PfsError("unicv.db: se esperaba SCEIFTBL en $pos")
            val iver = u32(page, 8).toInt()
            val pSize = u32(page, 12).toInt()
            val btMax = u32(page, 16).toInt()
            val nSectors = u32(page, 20).toInt()
            val fsecSize = u32(page, 24).toInt()
            if (pSize != PAGE_SIZE || btMax != binTreeMax || fsecSize != FILE_SECTOR_SIZE)
                throw PfsError("unicv.db: campos SCEIFTBL inesperados")
            if (iver != 1 && iver != 2) throw PfsError("unicv.db: versión de tabla inesperada $iver")
            if (slice(page, 28, 32).any { it != 0.toByte() } || slice(page, 72, page.size).any { it != 0.toByte() })
                throw PfsError("unicv.db: relleno SCEIFTBL no nulo")
            val dbseed = if (iver == 2) slice(page, 52, 72) else null
            val icvSalt = off2page(pos + PAGE_SIZE)
            pos += PAGE_SIZE

            val signatures = mutableListOf<ByteArray>()
            var remaining = nSectors
            while (remaining > 0) {
                val thisPageSigs = minOf(remaining, binTreeMax)
                val page2 = slice(data, pos, pos + PAGE_SIZE)
                val binTreeSize = u32(page2, 0)
                val sigSize = u32(page2, 4)
                val nSigs = u32(page2, 8).toInt()
                val pad = u32(page2, 12)
                if (sigSize != SIG_SIZE.toLong() || pad != 0L || nSigs != thisPageSigs ||
                    binTreeSize != (binTreeMax * SIG_SIZE + 16).toLong())
                    throw PfsError("unicv.db: cabecera de tabla de firmas inválida")
                var o = 16
                for (i in 0 until nSigs) {
                    signatures.add(slice(page2, o, o + SIG_SIZE))
                    o += SIG_SIZE
                }
                if (slice(page2, o, page2.size).any { it != 0.toByte() })
                    throw PfsError("unicv.db: relleno de firmas no nulo")
                pos += PAGE_SIZE
                remaining -= thisPageSigs
            }
            tables.add(UnicvTable(icvSalt, iver, fsecSize, dbseed, nSectors, signatures))
        }
        return tables
    }

    /** Empareja cada tabla unicv.db con un fichero real mediante el HMAC del primer sector. */
    fun bruteforceMap(
        tables: List<UnicvTable>, firstSectors: Map<String, ByteArray>,
        klicensee: ByteArray, filesSalt: Long,
    ): Map<Int, String> {
        val remaining = linkedMapOf<String, ByteArray>().apply { putAll(firstSectors) }
        val mapping = mutableMapOf<Int, String>()
        for (t in tables) {
            if (t.numSectors == 0 || t.signatures.isEmpty()) continue
            val secret = deriveSecret(klicensee, filesSalt, t.icvSalt)
            val sigKey = hmacSha1(secret, le32(0))
            val target = t.signatures[0]
            val found = remaining.entries.firstOrNull { (_, block) ->
                hmacSha1(sigKey, block).contentEquals(target)
            }?.key ?: throw PfsError("unicv.db: ningún fichero coincide con la tabla en icv_salt=${t.icvSalt} (¿klicensee incorrecto?)")
            mapping[t.icvSalt] = found
            remaining.remove(found)
        }
        return mapping
    }

    fun decryptSector(
        chunk: ByteArray, index: Int, table: UnicvTable,
        drvKey: ByteArray?, tweakEncKey: ByteArray, secret: ByteArray,
    ): ByteArray {
        val sigKey = hmacSha1(secret, le32(index.toLong()))
        if (!hmacSha1(sigKey, chunk).contentEquals(table.signatures[index]))
            throw PfsError("Sector $index: ICV incorrecto (klicensee incorrecto o datos dañados)")
        if (drvKey == null) return chunk
        val sectorOffset = table.fileSectorSize.toLong() * index
        val tweak0 = le32(sectorOffset) + le32(sectorOffset ushr 32) + ByteArray(8)
        val tweak = ByteArray(16) { i -> (tweak0[i].toInt() xor tweakEncKey[i].toInt()).toByte() }
        return cbcCts(drvKey, tweak, chunk, false)
    }

    /**
     * Descifra un árbol PFS completo de `root` a `outDir`.
     * Llama a `onProgress(texto, procesados, total)` para informar del avance.
     */
    fun decryptTree(
        root: DocNode, klicensee: ByteArray, outDir: DocNode,
        onProgress: (String, Int, Int) -> Unit = { _, _, _ -> },
        cancelled: () -> Boolean = { false },
    ): Result {
        val filesDb = root.child("sce_pfs")?.child("files.db")?.openRead()?.use { it.readBytes() }
            ?: throw PfsError("Falta sce_pfs/files.db")
        val unicvDb = root.child("sce_pfs")?.child("unicv.db")?.openRead()?.use { it.readBytes() }
            ?: throw PfsError("Falta sce_pfs/unicv.db")

        val (header, entries) = parseFilesDb(filesDb, klicensee)
        val tables = parseUnicvDb(unicvDb)

        // Recoger ficheros reales (excluyendo sce_pfs y sce_sys/package)
        val real = mutableMapOf<String, DocNode>()
        fun walk(node: DocNode, rel: String) {
            if (cancelled()) throw InterruptedException("Cancelado")
            if (rel == "sce_pfs" || rel.startsWith("sce_pfs/")) return
            if (!node.isDirectory) {
                if (rel != "sce_sys/package" && !rel.startsWith("sce_sys/package/")) real[rel] = node
                return
            }
            for (c in node.children()) {
                val r = if (rel.isEmpty()) c.name else "$rel/${c.name}"
                if (r == "sce_sys/package") continue
                walk(c, r)
            }
        }
        walk(root, "")

        // Leer únicamente el primer sector de cada fichero para el mapeo
        val firstSectors = mutableMapOf<String, ByteArray>()
        for ((rel, node) in real) {
            if (cancelled()) throw InterruptedException("Cancelado")
            node.openRead().use { input ->
                val buf = ByteArrayOutputStream()
                val tmp = ByteArray(FILE_SECTOR_SIZE)
                var read = input.read(tmp)
                while (read > 0) { buf.write(tmp, 0, read); if (buf.size() >= FILE_SECTOR_SIZE) break; read = input.read(tmp) }
                firstSectors[rel] = buf.toByteArray().copyOfRange(0, minOf(buf.size(), FILE_SECTOR_SIZE))
            }
        }
        val pageMap = bruteforceMap(tables, firstSectors, klicensee, header.filesSalt)
        val tablesBySalt: Map<Int, UnicvTable> = tables.associateBy { it.icvSalt }
        val tableByPath: Map<String, UnicvTable> = pageMap.entries.associate { (salt, path) -> path to tablesBySalt[salt]!! }

        var nDirs = 0
        for (path in entries.filter { isDir(it.type) }.map { it.path }) {
            var cur = outDir
            for (part in path.split('/')) cur = cur.ensureChild(part, true)
            nDirs++
        }

        var nDec = 0; var nCopy = 0; var nEmpty = 0
        val total = entries.size
        var done = 0
        for (entry in entries) {
            if (cancelled()) throw InterruptedException("Cancelado")
            done++
            onProgress(entry.path, done, total)
            if (isDir(entry.type)) continue
            val parts = entry.path.split('/')
            var destDir = outDir
            for (p in parts.dropLast(1)) destDir = destDir.ensureChild(p, true)
            val dest = destDir.ensureChild(parts.last(), false)

            if (entry.size == 0L) {
                dest.openWrite().close()
                nEmpty++
                continue
            }
            val src = real[entry.path] ?: throw PfsError("files.db lista ${entry.path} pero falta en el sistema de archivos")
            val decrypt = when {
                isUnencrypted(entry.type) -> false
                isEncrypted(entry.type) -> true
                else -> throw PfsError("Tipo de fichero inesperado 0x${entry.type.toString(16)} para ${entry.path}")
            }
            val table = tableByPath[entry.path] ?: throw PfsError("Sin tabla unicv.db para ${entry.path}")
            val (decKey, tweakKey) = deriveFileKeys(klicensee, header.filesSalt, table.icvSalt, table.dbseed)
            val drvKey = if (decrypt) f00dUnwrap(decKey) else null
            val secret = deriveSecret(klicensee, header.filesSalt, table.icvSalt)

            src.openRead().use { input ->
                dest.openWrite().use { output: OutputStream ->
                    val buf = ByteArray(FILE_SECTOR_SIZE)
                    var idx = 0
                    var written = 0L
                    while (written < entry.size) {
                        if (cancelled()) throw InterruptedException("Cancelado")
                        val want = minOf(FILE_SECTOR_SIZE.toLong(), entry.size - written).toInt()
                        val chunk = readFully(input, want)
                        if (chunk.size != want) throw PfsError("${entry.path}: fichero más corto de lo declarado")
                        val plain = decryptSector(chunk, idx, table, drvKey, tweakKey, secret)
                        output.write(plain, 0, want)
                        written += want
                        idx++
                    }
                }
            }
            if (decrypt) nDec++ else nCopy++
        }
        return Result(nDec, nCopy, nEmpty, nDirs)
    }

    private fun readFully(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(out, off, n - off)
            if (r < 0) break
            off += r
        }
        return if (off == n) out else out.copyOf(off)
    }
}
