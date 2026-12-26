package net.zerotrust.notes

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.media.ExifInterface
import android.net.Uri
import java.io.ByteArrayInputStream
import java.io.OutputStream
import kotlin.math.roundToInt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.SecureBytes

/** No cache, filesystem path or image loader. Only fresh JPEG pixels enter the vault. */
internal object AttachmentImages {
    private const val MAX_SOURCE = 16 * 1024 * 1024

    suspend fun import(resolver: ContentResolver, uri: Uri): NoteAttachment = withContext(Dispatchers.IO) {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT) { "请选择系统文件或照片中的图片" }
        val buffer = ByteArray(MAX_SOURCE)
        try {
            var length = 0
            requireNotNull(resolver.openInputStream(uri)) { "无法打开图片" }.use { input ->
                while (length < buffer.size) {
                    ensureActive()
                    val n = input.read(buffer, length, buffer.size - length)
                    if (n <= 0) break
                    length += n
                }
                require(input.read() == -1) { "原图超过 16 MiB，请先缩小图片" }
            }
            ensureActive()
            val bitmap = decode(buffer, length, NoteAttachment.MAX_EDGE)
            try {
                ensureActive()
                val transform = orientation(buffer, length)
                for (edge in listOf(1600, 1280, 960, 720)) {
                    ensureActive()
                    val fresh = render(bitmap, transform, edge)
                    try {
                        for (quality in listOf(90, 78, 62)) {
                            ensureActive()
                            encode(fresh, quality)?.let { return@withContext it }
                        }
                    } finally {
                        release(fresh)
                    }
                }
                error("压缩后仍超过 512 KiB，请换一张图片")
            } finally {
                release(bitmap)
            }
        } finally {
            buffer.fill(0)
        }
    }

    fun preview(image: NoteAttachment, full: Boolean): Bitmap = image.useImageBytes { data ->
        decode(data, data.size, if (full) NoteAttachment.MAX_EDGE else 192, image)
    }

    private fun decode(bytes: ByteArray, length: Int, edge: Int, expected: NoteAttachment? = null): Bitmap {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, length, options)
        val largest = maxOf(options.outWidth, options.outHeight)
        require(largest <= 65535 && options.outWidth > 0 && options.outHeight > 0) { "图片损坏或尺寸不支持" }
        if (expected != null) {
            require(options.outWidth == expected.width && options.outHeight == expected.height &&
                options.outMimeType == expected.mimeType) { "图片信息校验失败" }
        }
        options.inJustDecodeBounds = false
        options.inMutable = true
        options.inSampleSize = 1
        while (largest / options.inSampleSize >= edge * 2) options.inSampleSize *= 2
        return requireNotNull(BitmapFactory.decodeByteArray(bytes, 0, length, options)) { "无法解码图片" }
    }

    private fun orientation(data: ByteArray, length: Int): Int = try {
        ByteArrayInputStream(data, 0, length).use {
            ExifInterface(it).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
        }
    } catch (_: Exception) {
        ExifInterface.ORIENTATION_NORMAL
    }

    private fun render(bitmap: Bitmap, orientation: Int, edge: Int): Bitmap {
        val width = bitmap.width
        val height = bitmap.height
        val scale = minOf(1f, edge.toFloat() / maxOf(width, height))
        val swap = orientation in 5..8
        val w = ((if (swap) height else width) * scale).roundToInt().coerceIn(1, edge)
        val h = ((if (swap) width else height) * scale).roundToInt().coerceIn(1, edge)
        val matrix = Matrix().apply {
            postTranslate(-width / 2f, -height / 2f)
            when (orientation) {
                2 -> postScale(-1f, 1f)
                3 -> postRotate(180f)
                4 -> postScale(1f, -1f)
                5 -> { postRotate(90f); postScale(-1f, 1f) }
                6 -> postRotate(90f)
                7 -> { postRotate(90f); postScale(1f, -1f) }
                8 -> postRotate(-90f)
            }
            postScale(scale, scale)
            postTranslate(w / 2f, h / 2f)
        }
        val fresh = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        try {
            val canvas = Canvas(fresh)
            canvas.drawColor(Color.WHITE)
            canvas.drawBitmap(bitmap, matrix, Paint(Paint.FILTER_BITMAP_FLAG))
            return fresh
        } catch (error: Throwable) {
            release(fresh)
            throw error
        }
    }

    // Continue accepting native compressor writes after overflow without growing a buffer.
    private fun encode(bitmap: Bitmap, quality: Int): NoteAttachment? {
        val data = ByteArray(NoteAttachment.MAX_BYTES)
        var written = 0
        val sink = object : OutputStream() {
            override fun write(value: Int) {
                if (written < data.size) data[written] = value.toByte()
                written++
            }

            override fun write(bytes: ByteArray, off: Int, len: Int) {
                if (written + len <= data.size) bytes.copyInto(data, written, off, off + len)
                written += len
            }
        }
        return try {
            if (!bitmap.compress(Bitmap.CompressFormat.JPEG, quality, sink) || written !in 1..data.size) return null
            SecureBytes.use(data.copyOf(written)) { NoteAttachment.fromEncoded(it, bitmap.width, bitmap.height) }
        } finally {
            data.fill(0)
        }
    }

    fun release(bitmap: Bitmap) {
        if (bitmap.isRecycled) return
        if (bitmap.isMutable) bitmap.eraseColor(Color.TRANSPARENT)
        bitmap.recycle()
    }
}
