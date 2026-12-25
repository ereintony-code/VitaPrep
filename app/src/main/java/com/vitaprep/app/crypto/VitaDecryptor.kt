package com.vitaprep.app.crypto

import com.vitaprep.app.crypto.CryptoHelpers.hex
import com.vitaprep.app.crypto.CryptoHelpers.slice
import java.io.OutputStream

/**
 * Punto de entrada único: analiza una carpeta de datos de Vita, determina si
 * está cifrada y, si procede, la descifra (PFS + SELF), igual que
 * decrypt/vitadecrypt/game.py del repositorio.
 */
object VitaDecryptor {
    private val SCE_MAGIC = byteArrayOf('S'.code.toByte(), 'C'.code.toByte(), 'E'.code.toByte(), 0)
    private val CPK_MAGIC = byteArrayOf('C'.code.toByte(), 'P'.code.toByte(), 'K'.code.toByte(), ' '.code.toByte())
    private val ELF_MAGIC = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    private val SFO_MAGIC = byteArrayOf(0, 'P'.code.toByte(), 'S'.code.toByte(), 'F'.code.toByte())

    enum class Estado { CIFRADO, DESCIFRADO, MIXTO, NO_RECONOCIDO }

    data class Analisis(
        val estado: Estado,
        val ruta: String,
        val pfsCifrado: Boolean,
        val selfsCifrados: Int,
        val archivosCifrados: Int,
        val archivosEnClaro: Int,
        val licencia: RifInfo?,
        val licenciaOrigen: String,
        val titleId: String,
        val version: String,
        val contentId: String,
        val titulo: String,
        val detalles: List<Detalle>,
        val numContenidos: Int = 1,
    ) {
        val requiereKlicensee: Boolean get() = pfsCifrado || selfsCifrados > 0
        val puedeDescifrar: Boolean get() = estado == Estado.CIFRADO || estado == Estado.MIXTO
    }

    data class Detalle(val ruta: String, val tipo: String, val cifrado: Boolean)

    data class ResultadoDescifrado(
        val pfsDecrypted: Int, val pfsCopied: Int, val pfsEmpty: Int,
        val selfsDecrypted: Int, val selfsFailed: Int, val avisos: List<String>,
    )

    /** Muestra los primeros N bytes de un archivo sin cargarlo entero. */
    private fun head(node: DocNode, n: Int): ByteArray = node.openRead().use { input ->
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) break
            off += r
        }
        buf.copyOf(off)
    }

    /** Busca sce_sys/package/work.bin (o .rif) en la raíz o un nivel por debajo. */
    private fun findLicense(root: DocNode): Pair<RifInfo?, String> {
        val candidates = mutableListOf<DocNode>()
        root.child("sce_sys")?.child("package")?.child("work.bin")?.let { candidates.add(it) }
        if (candidates.isEmpty()) {
            for (c in root.children()) {
                c.child("sce_sys")?.child("package")?.child("work.bin")?.let { candidates.add(it) }
            }
        }
        for (c in candidates) {
            val bytes = head(c, 1024)
            if (bytes.size == 512 || bytes.size == 1024) {
                return try { Rif.parse(bytes.copyOf(512)) to "work.bin (automático)" }
                       catch (_: Exception) { null to "work.bin ilegible" }
            }
        }
        return null to "sin licencia"
    }

    /** Localiza subcarpetas que son raíces de contenido Vita (tienen sce_pfs o param.sfo). */
    private fun contentRoots(root: DocNode): List<Pair<DocNode, String>> {
        fun isContent(n: DocNode) =
            n.child("sce_pfs")?.child("files.db") != null || n.child("sce_sys")?.child("param.sfo") != null
        if (isContent(root)) return listOf(root to "")
        val found = mutableListOf<Pair<DocNode, String>>()
        fun scan(node: DocNode, rel: String, depth: Int) {
            if (depth > 3 || found.size >= 80) return
            if (isContent(node)) { found.add(node to rel); return }
            for (c in node.children()) {
                val r = if (rel.isEmpty()) c.name else "$rel/${c.name}"
                scan(c, r, depth + 1)
            }
        }
        scan(root, "", 0)
        return found
    }

    /** Busca un work.bin en la raíz o hasta 3 niveles de profundidad. */
    private fun findLicenseDeep(root: DocNode): Pair<RifInfo?, String> {
        findLicense(root).let { if (it.first != null) return it }
        var found: Pair<RifInfo?, String> = null to "sin licencia"
        fun scan(node: DocNode, depth: Int) {
            if (depth > 3 || found.first != null) return
            for (c in node.children()) {
                if (!c.isDirectory) continue
                val r = findLicense(c)
                if (r.first != null) { found = r.first to "work.bin (del juego)"; return }
                scan(c, depth + 1)
                if (found.first != null) return
            }
        }
        scan(root, 0)
        return found
    }

    /** Inspecciona la ruta elegida y dictamina si está cifrada. */
    fun analyze(root: DocNode): Analisis {
        val roots = contentRoots(root)
        val primary = roots.firstOrNull()?.first ?: root
        val filesDb = primary.child("sce_pfs")?.child("files.db")
        val pfsMagic = filesDb?.let { String(head(it, 8), Charsets.US_ASCII) } ?: ""
        val pfsCifrado = pfsMagic == "SCENGPFS"

        val (licencia, licenciaOrigen) = findLicense(primary).let {
            if (it.first != null || roots.size <= 1) it else findLicenseDeep(root)
        }
        val paramSfo = primary.child("sce_sys")?.child("param.sfo")
        val sfo = paramSfo?.let { Sfo.parse(head(it, 4096)) } ?: Sfo.Info()

        var selfs = 0
        var encrypted = 0
        var plain = 0
        val detalles = mutableListOf<Detalle>()
        val maxFiles = 600

        fun walk(node: DocNode, rel: String) {
            if (detalles.size >= maxFiles) return
            if (node.isDirectory) {
                for (c in node.children()) {
                    val r = if (rel.isEmpty()) c.name else "$rel/${c.name}"
                    walk(c, r)
                }
                return
            }
            val h = head(node, 4)
            val isSelf = h.contentEquals(SCE_MAGIC)
            val isCpk = h.contentEquals(CPK_MAGIC)
            val isElf = h.contentEquals(ELF_MAGIC)
            val isSfo = h.contentEquals(SFO_MAGIC)
            val isDb = h.size == 4 && (String(h, Charsets.US_ASCII) == "SCEN" || String(h, Charsets.US_ASCII) == "SCEI")
            if (isSelf) selfs++
            if (isSelf || isDb) encrypted++ else if (isCpk || isElf || isSfo) plain++
            val tipo = when {
                isSelf -> "SELF cifrado"
                isDb -> "Base de datos PFS"
                isCpk -> "CPK en claro"
                isElf -> "ELF en claro"
                isSfo -> "param.sfo"
                else -> "Otro"
            }
            if (isSelf || isDb || isCpk || isElf || isSfo) {
                detalles.add(Detalle(rel, tipo, isSelf || isDb))
            }
        }
        walk(root, "")

        val estado = when {
            pfsCifrado || selfs > 0 -> {
                if (plain > 0 && encrypted > 0) Estado.MIXTO else Estado.CIFRADO
            }
            encrypted > 0 -> if (plain > 0) Estado.MIXTO else Estado.CIFRADO
            plain > 0 -> Estado.DESCIFRADO
            else -> Estado.NO_RECONOCIDO
        }
        return Analisis(
            estado = estado,
            ruta = root.displayPath(),
            pfsCifrado = pfsCifrado,
            selfsCifrados = selfs,
            archivosCifrados = encrypted,
            archivosEnClaro = plain,
            licencia = licencia,
            licenciaOrigen = licenciaOrigen,
            titleId = sfo.titleId,
            version = sfo.version,
            contentId = sfo.contentId,
            titulo = sfo.title,
            detalles = detalles,
            numContenidos = roots.size,
        )
    }

    /** Descifra `input` (una carpeta o un volcado completo con app/patch/addcont) en `outDir`. */
    fun decrypt(
        input: DocNode, outDir: DocNode,
        klicenseeOverride: ByteArray? = null,
        onProgress: (String, Int, Int) -> Unit = { _, _, _ -> },
        cancelled: () -> Boolean = { false },
        keepOriginalNames: Boolean = false,
    ): ResultadoDescifrado {
        val roots = contentRoots(input)
        val publicFallback = { node: DocNode ->
            val sfo = node.child("sce_sys")?.child("param.sfo")
            val titleId = sfo?.let { Sfo.parse(head(it, 4096)).titleId }.orEmpty()
            TitleKeys.forTitle(titleId)
        }
        if (roots.size > 1) {
            val fallback = klicenseeOverride ?: findLicenseDeep(input).first?.klicensee
            var total = ResultadoDescifrado(0, 0, 0, 0, 0, mutableListOf())
            val avisos = mutableListOf<String>()
            for ((node, rel) in roots) {
                if (cancelled()) throw InterruptedException("Cancelado")
                var dest = outDir
                for (part in rel.split('/')) dest = dest.ensureChild(part, true)
                val localKlic = klicenseeOverride ?: findLicense(node).first?.klicensee
                    ?: fallback ?: publicFallback(node)
                val r = decryptSingle(node, dest, localKlic,
                    onProgress = { t, d, n -> onProgress("$rel · $t", d, n) },
                    cancelled = cancelled,
                    keepOriginalNames = keepOriginalNames)
                total = ResultadoDescifrado(
                    total.pfsDecrypted + r.pfsDecrypted,
                    total.pfsCopied + r.pfsCopied,
                    total.pfsEmpty + r.pfsEmpty,
                    total.selfsDecrypted + r.selfsDecrypted,
                    total.selfsFailed + r.selfsFailed,
                    avisos,
                )
                avisos.addAll(r.avisos)
            }
            return total.copy(avisos = avisos)
        }
        val klic = klicenseeOverride ?: findLicense(input).first?.klicensee
            ?: findLicenseDeep(input).first?.klicensee ?: publicFallback(input)
        return decryptSingle(input, outDir, klic, onProgress, cancelled, keepOriginalNames)
    }

    private fun decryptSingle(
        input: DocNode, outDir: DocNode,
        klic: ByteArray?,
        onProgress: (String, Int, Int) -> Unit,
        cancelled: () -> Boolean,
        keepOriginalNames: Boolean = false,
    ): ResultadoDescifrado {
        val filesDb = input.child("sce_pfs")?.child("files.db")
        val pfsCifrado = filesDb != null &&
                String(head(filesDb, 8), Charsets.US_ASCII) == "SCENGPFS"

        var nDec = 0; var nCopy = 0; var nEmpty = 0
        if (pfsCifrado) {
            if (klic == null) throw IllegalStateException(
                "La carpeta está cifrada con PFS y no se encontró work.bin. Indica el klicensee de 16 bytes en hexadecimal."
            )
            val r = Pfs.decryptTree(input, klic, outDir, onProgress, cancelled)
            nDec = r.decrypted; nCopy = r.copied; nEmpty = r.empty
        } else {
            copyTree(input, outDir, onProgress, cancelled)
        }

        // Descifrar cada SELF -> <nombre>.elf hermano
        var selfOk = 0; var selfFail = 0
        val avisos = mutableListOf<String>()
        val selfs = mutableListOf<Pair<DocNode, String>>()
        fun collect(node: DocNode, rel: String) {
            if (cancelled()) throw InterruptedException("Cancelado")
            if (node.isDirectory) {
                for (c in node.children()) {
                    val r = if (rel.isEmpty()) c.name else "$rel/${c.name}"
                    collect(c, r)
                }
            } else if (node.name !in listOf("game.json", "license.rif") &&
                       head(node, 4).contentEquals(SCE_MAGIC)) {
                selfs.add(node to rel)
            }
        }
        collect(outDir, "")
        for ((node, rel) in selfs) {
            if (cancelled()) throw InterruptedException("Cancelado")
            onProgress("SELF: $rel", selfOk + selfFail, selfs.size)
            val data = node.openRead().use { it.readBytes() }
            try {
                val elf = SceSelf.decrypt(data, klic, verifyDigest = true)
                val (targetUri, targetName) = if (keepOriginalNames) {
                    // Sobrescribe el archivo ya copiado en outDir conservando su nombre original
                    // (p. ej. eboot.bin, libc.suprx). El original en input nunca se modifica.
                    node.uri to node.name
                } else {
                    val parent = node.file.parentFile
                        ?: throw IllegalStateException("Sin directorio padre para ${node.name}")
                    val elfDoc = parent.findFile("${node.name}.elf")
                        ?: parent.createFile("", "${node.name}.elf")
                        ?: throw IllegalStateException("No se pudo crear ${node.name}.elf")
                    elfDoc.uri to (elfDoc.name ?: "${node.name}.elf")
                }
                val out = node.resolver.openOutputStream(targetUri)
                    ?: throw IllegalStateException("No se pudo escribir $targetName")
                out.use { it.write(elf) }
                selfOk++
            } catch (e: Exception) {
                if (rel.replace('\\', '/').startsWith("sce_sys/")) {
                    avisos.add("Omitido $rel (módulo del sistema, no código del juego): ${e.message}")
                } else {
                    avisos.add("Fallo $rel: ${e.message}")
                    selfFail++
                }
            }
        }
        return ResultadoDescifrado(nDec, nCopy, nEmpty, selfOk, selfFail, avisos)
    }

    private fun copyTree(
        src: DocNode, dst: DocNode,
        onProgress: (String, Int, Int) -> Unit,
        cancelled: () -> Boolean,
    ) {
        val all = mutableListOf<Pair<DocNode, String>>()
        fun collect(node: DocNode, rel: String) {
            if (rel == "sce_pfs") return
            if (node.isDirectory) {
                var cur = dst
                for (p in rel.split('/').filter { it.isNotEmpty() }) cur = cur.ensureChild(p, true)
                for (c in node.children()) {
                    val r = if (rel.isEmpty()) c.name else "$rel/${c.name}"
                    if (r == "sce_sys/package") continue
                    collect(c, r)
                }
            } else {
                all.add(node to rel)
            }
        }
        collect(src, "")
        for (i in all.indices) {
            if (cancelled()) throw InterruptedException("Cancelado")
            val (node, rel) = all[i]
            onProgress("Copia: $rel", i + 1, all.size)
            val parts = rel.split('/')
            var dir = dst
            for (p in parts.dropLast(1)) dir = dir.ensureChild(p, true)
            val target = dir.ensureChild(parts.last(), false)
            node.openRead().use { input -> target.openWrite().use { output -> input.copyTo(output, 1 shl 16) } }
        }
    }

    fun klicenseeFromHex(s: String): ByteArray {
        val clean = s.trim().replace(" ", "").replace("0x", "")
        require(clean.length == 32) { "El klicensee debe tener 32 caracteres hexadecimales (16 bytes)" }
        return SceKeys.hex(clean)
    }

    fun formatKlicensee(b: ByteArray): String = CryptoHelpers.hex(b)
}
