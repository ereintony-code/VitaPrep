package com.vitaprep.app.crypto

import android.content.ContentResolver
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.io.InputStream
import java.io.OutputStream

/**
 * Capa de acceso a archivos sobre SAF (Storage Access Framework).
 * Permite trabajar con carpetas de cualquier ubicación que el usuario autorice
 * (almacenamiento interno, tarjeta SD, etc.) sin permisos de almacenamiento amplios.
 */
class DocNode(
    val resolver: ContentResolver,
    val file: DocumentFile,
) {
    val name: String get() = file.name ?: ""
    val uri: Uri get() = file.uri
    val isDirectory: Boolean get() = file.isDirectory
    val length: Long get() = file.length()

    fun children(): List<DocNode> = file.listFiles().map { DocNode(resolver, it) }

    fun child(name: String): DocNode? = file.findFile(name)?.let { DocNode(resolver, it) }

    fun ensureChild(name: String, directory: Boolean): DocNode {
        val existing = file.findFile(name)
        if (existing != null) return DocNode(resolver, existing)
        val created = (if (directory) file.createDirectory(name) else file.createFile("", name))
            ?: throw IllegalStateException("No se pudo crear $name en ${this.name}")
        return DocNode(resolver, created)
    }

    fun openRead(): InputStream =
        resolver.openInputStream(uri) ?: throw IllegalStateException("No se pudo abrir para lectura: $name")

    fun openWrite(truncate: Boolean = true): OutputStream =
        resolver.openOutputStream(uri, if (truncate) "wt" else "wa")
            ?: throw IllegalStateException("No se pudo abrir para escritura: $name")

    /** Ruta legible para mostrar en la interfaz (mejor esfuerzo). */
    fun displayPath(): String {
        val id = DocumentsContractCompat.getDocumentId(uri)
        if (id != null) {
            val colon = id.lastIndexOf(':')
            val tail = if (colon >= 0) id.substring(colon + 1) else id
            if (tail.startsWith("/") || tail.contains("/")) return tail
        }
        return name
    }
}

private object DocumentsContractCompat {
    fun getDocumentId(uri: Uri): String? = try {
        android.provider.DocumentsContract.getDocumentId(uri)
    } catch (_: Exception) {
        null
    }
}
