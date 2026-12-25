package com.vitaprep.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.lifecycleScope
import com.vitaprep.app.crypto.DocNode
import com.vitaprep.app.crypto.TitleKeys
import com.vitaprep.app.crypto.VitaDecryptor
import com.vitaprep.app.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.NumberFormat

class MainActivity : AppCompatActivity() {
    private lateinit var b: ActivityMainBinding
    private var inputUri: Uri? = null
    private var outputUri: Uri? = null
    private var analysis: VitaDecryptor.Analisis? = null
    private var job: Job? = null
    private var cancelled = false

    private val pickInput = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode != Activity.RESULT_OK) return@registerForActivityResult
        val uri = res.data?.data ?: return@registerForActivityResult
        contentResolver.takePersistableUriPermission(uri,
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        inputUri = uri
        val doc = DocumentFile.fromTreeUri(this, uri)
        b.inputPath.text = doc?.name ?: uri.toString()
        b.btnAnalyze.isEnabled = true
        b.btnDecrypt.isEnabled = false
        resetStats()
        showStatus("SIN ANALIZAR", R.color.color_neutral_bg, R.color.color_ink)
        b.statusExplain.text = "Pulsa «Analizar estado» para comprobar el estado de esta ruta."
        b.gameInfo.visibility = View.GONE
        b.licenseInfo.visibility = View.GONE
        b.klicenseeInput.setText("")
        b.logText.visibility = View.GONE
        setStep(1)
    }

    private val pickOutput = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode != Activity.RESULT_OK) return@registerForActivityResult
        val uri = res.data?.data ?: return@registerForActivityResult
        contentResolver.takePersistableUriPermission(uri,
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        outputUri = uri
        val doc = DocumentFile.fromTreeUri(this, uri)
        b.outputPath.text = "Carpeta de salida: ${doc?.name ?: uri}"
        updateDecryptButton()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)
        setStep(0)
        b.btnDecrypt.isEnabled = false

        b.btnSelectInput.setOnClickListener { openTreePicker(pickInput) }
        b.btnSelectOutput.setOnClickListener { openTreePicker(pickOutput) }
        b.btnAnalyze.setOnClickListener {
            if (inputUri == null) Toast.makeText(this, "Selecciona primero una carpeta", Toast.LENGTH_SHORT).show()
            else runAnalysis()
        }
        b.btnDecrypt.setOnClickListener {
            if (job?.isActive == true) cancelled = true else runDecryption()
        }
    }

    private fun openTreePicker(launcher: androidx.activity.result.ActivityResultLauncher<Intent>) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
        launcher.launch(intent)
    }

    private fun rootNode(): DocNode? {
        val uri = inputUri ?: return null
        val doc = DocumentFile.fromTreeUri(this, uri) ?: return null
        return DocNode(contentResolver, doc)
    }

    private fun runAnalysis() {
        val root = rootNode() ?: return
        b.btnAnalyze.isEnabled = false
        showStatus("ANALIZANDO…", R.color.color_neutral_bg, R.color.color_ink)
        b.statusExplain.text = "Inspeccionando los encabezados de los archivos…"
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { VitaDecryptor.analyze(root) } }
            b.btnAnalyze.isEnabled = true
            result.onSuccess { a ->
                analysis = a
                renderAnalysis(a)
                updateDecryptButton()
            }.onFailure { e ->
                showStatus("ERROR", R.color.color_err_bg, R.color.color_err)
                b.statusExplain.text = "No se pudo analizar: ${e.message}"
            }
        }
    }

    private fun renderAnalysis(a: VitaDecryptor.Analisis) {
        val (label, bg, fg, explain) = when (a.estado) {
            VitaDecryptor.Estado.CIFRADO -> Quad(
                "PROTEGIDO  ·  REQUIERE PREPARACIÓN", R.color.color_warn_bg, R.color.color_warn,
                "Los archivos están protegidos por las capas PFS/SELF de PS Vita. " +
                    "Debes prepararlos antes de usarlos en PC o en el emulador. " +
                    "Carpetas de contenido detectadas: ${a.numContenidos}."
            )
            VitaDecryptor.Estado.MIXTO -> Quad(
                "MIXTO  ·  HAY CONTENIDO POR PREPARAR", R.color.color_warn_bg, R.color.color_warn,
                "Se encontraron ${a.archivosCifrados} elementos protegidos y ${a.archivosEnClaro} en claro. " +
                    "La preparación actuará sobre los que siguen protegidos."
            )
            VitaDecryptor.Estado.DESCIFRADO -> Quad(
                "LISTO  ·  SIN PROTECCIÓN", R.color.color_ok_bg, R.color.color_ok,
                "No se detectaron capas de protección: los archivos ya están en claro " +
                    "(${a.archivosEnClaro} elementos legibles). No necesitas preparar nada."
            )
            VitaDecryptor.Estado.NO_RECONOCIDO -> Quad(
                "NO RECONOCIDO", R.color.color_neutral_bg, R.color.color_warn,
                "No se hallaron marcadores PFS/SELF ni ficheros de juego reconocibles. " +
                    "Selecciona la carpeta del título o la carpeta que contiene app/, patch/ y addcont/."
            )
        }
        showStatus(label, bg, fg)
        b.statusExplain.text = explain

        b.statPfs.text = if (a.pfsCifrado) "SÍ" else "NO"
        b.statSelf.text = a.selfsCifrados.toString()
        b.statPlain.text = a.archivosEnClaro.toString()
        b.statLic.text = if (a.licencia != null) "SÍ" else "NO"

        if (a.titleId.isNotEmpty()) {
            b.gameInfo.visibility = View.VISIBLE
            b.gameInfo.text = "Juego: ${a.titleId}  v${a.version}\n${a.titulo}"
        } else {
            b.gameInfo.visibility = View.GONE
        }
        a.licencia?.let { lic ->
            b.licenseInfo.visibility = View.VISIBLE
            b.licenseInfo.text = "Clave de la copia (${a.licenciaOrigen})\n" +
                "Content ID: ${lic.contentId}\n" +
                "Clave: ${VitaDecryptor.formatKlicensee(lic.klicensee)}"
        }
        // Si no hay work.bin/license.rif, proponer la clave pública del título (B)
        if (a.licencia == null) {
            val pubHex = TitleKeys.hexFor(a.titleId)
            if (pubHex != null) {
                if (b.klicenseeInput.text?.toString().isNullOrBlank()) {
                    b.klicenseeInput.setText(pubHex)
                }
                b.licenseInfo.visibility = View.VISIBLE
                b.licenseInfo.text = "Clave pública del título aplicada (${a.titleId})\n" +
                    "Clave: $pubHex"
            }
        }

        val sb = StringBuilder()
        a.detalles.take(40).forEach { d ->
            sb.append(if (d.cifrado) "[PROTEGIDO] " else "[EN CLARO] ")
                .append(d.ruta).append("  —  ").append(d.tipo).append('\n')
        }
        if (a.detalles.size > 40) sb.append("… y ${a.detalles.size - 40} elementos más")
        b.logText.visibility = View.VISIBLE
        b.logText.text = sb.toString()

        setStep(if (a.puedeDescifrar) 2 else 3)
    }

    private fun resetStats() {
        b.statPfs.text = "—"
        b.statSelf.text = "—"
        b.statPlain.text = "—"
        b.statLic.text = "—"
    }

    private fun showStatus(label: String, bg: Int, fg: Int) {
        b.statusBadge.text = label
        b.statusBadge.setBackgroundColor(getColor(bg))
        b.statusBadge.setTextColor(getColor(fg))
    }

    private fun setStep(active: Int) {
        val pills = listOf(b.step1, b.step2, b.step3)
        pills.forEachIndexed { i, tv ->
            val on = i <= active
            tv.setBackgroundColor(getColor(if (on) R.color.color_primary else R.color.color_surface_variant))
            tv.setTextColor(getColor(if (on) R.color.color_on_primary else R.color.color_muted))
        }
    }

    private fun updateDecryptButton() {
        b.btnDecrypt.isEnabled = analysis?.puedeDescifrar == true && inputUri != null && outputUri != null
    }

    private fun runDecryption() {
        val root = rootNode() ?: return
        val outUri = outputUri
        if (outUri == null) {
            Toast.makeText(this, "Selecciona primero una carpeta de salida", Toast.LENGTH_SHORT).show()
            return
        }
        val outDoc = DocumentFile.fromTreeUri(this, outUri) ?: return
        val outNode = DocNode(contentResolver, outDoc)

        val klicOverride = b.klicenseeInput.text?.toString()?.trim().orEmpty()
        val klic = if (klicOverride.isEmpty()) null else {
            try {
                VitaDecryptor.klicenseeFromHex(klicOverride)
            } catch (e: Exception) {
                Toast.makeText(this, e.message, Toast.LENGTH_SHORT).show()
                return
            }
        }

        cancelled = false
        b.btnDecrypt.text = "Cancelar"
        b.btnAnalyze.isEnabled = false
        b.btnSelectInput.isEnabled = false
        b.btnSelectOutput.isEnabled = false
        b.progress.visibility = View.VISIBLE
        b.progressText.visibility = View.VISIBLE
        b.progressText.text = "Preparando…"
        setStep(3)
        val log = StringBuilder()
        b.logText.visibility = View.VISIBLE
        b.logText.text = ""

        var lastUpdate = 0L
        val fmt = NumberFormat.getIntegerInstance()

        job = lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    VitaDecryptor.decrypt(
                        root, outNode, klic,
                        onProgress = { text, done, total ->
                            val now = System.currentTimeMillis()
                            if (total <= 0 || now - lastUpdate > 120 || done == total) {
                                lastUpdate = now
                                launch(Dispatchers.Main) {
                                    b.progress.isIndeterminate = false
                                    b.progress.max = total.coerceAtLeast(1)
                                    b.progress.progress = done
                                    b.progressText.text = "${fmt.format(done)} / ${fmt.format(total)} · $text"
                                    log.append(text).append('\n')
                                    if (log.length > 4000) log.delete(0, log.length - 4000)
                                    b.logText.text = log.toString()
                                }
                            }
                        },
                        cancelled = { cancelled },
                        keepOriginalNames = b.chkOriginalNames.isChecked,
                    )
                }
            }
            b.progress.visibility = View.GONE
            b.progressText.visibility = View.GONE
            b.btnDecrypt.text = "Preparar ahora"
            b.btnAnalyze.isEnabled = true
            b.btnSelectInput.isEnabled = true
            b.btnSelectOutput.isEnabled = true
            updateDecryptButton()

            result.onSuccess { r ->
                showStatus("COMPLETADO", R.color.color_ok_bg, R.color.color_ok)
                b.statusExplain.text =
                    "PFS: ${r.pfsDecrypted} preparados, ${r.pfsCopied} copiados, ${r.pfsEmpty} vacíos\n" +
                    "SELF: ${r.selfsDecrypted} convertidos a ELF, ${r.selfsFailed} fallidos\n" +
                    "Salida: ${outDoc.name}"
                if (r.avisos.isNotEmpty()) {
                    r.avisos.take(10).forEach { log.append("AVISO: ").append(it).append('\n') }
                    b.logText.text = log.toString()
                }
                Toast.makeText(this@MainActivity, "Preparación completada", Toast.LENGTH_SHORT).show()
            }.onFailure { e ->
                val msg = if (e is InterruptedException) "Operación cancelada" else "Error: ${e.message}"
                showStatus("ERROR", R.color.color_err_bg, R.color.color_err)
                b.statusExplain.text = msg
                log.append(msg).append('\n')
                b.logText.text = log.toString()
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            }
        }
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}
