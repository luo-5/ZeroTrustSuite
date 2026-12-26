package net.zerotrust.ui.sync

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import net.zerotrust.crypto.WipeableByteArrayOutputStream

internal object EmergencyKitPdf {
    fun render(
        metadata: KitMetadata,
        syncKey: CharArray,
        admissionKey: CharArray?,
        includeAdmission: Boolean
    ): ByteArray {
        val document = PdfDocument()
        try {
            val size = PdfDocument.PageInfo.Builder(EmergencyKitLayout.WIDTH, EmergencyKitLayout.HEIGHT, 1).create()
            val page = document.startPage(size)
            try {
                page.canvas.drawColor(Color.WHITE)
                EmergencyKitLayout.draw(PdfPage(page.canvas), metadata, syncKey, admissionKey, includeAdmission)
            } finally {
                document.finishPage(page)
            }
            return WipeableByteArrayOutputStream(1024 * 1024).use { output ->
                document.writeTo(output)
                output.toByteArrayAndWipe()
            }
        } finally {
            document.close()
        }
    }

    private class PdfPage(private val canvas: Canvas) : KitPage {
        private val ink = Paint().apply { color = Color.BLACK }
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

        private fun format(size: Int, font: KitFont) {
            paint.textSize = size.toFloat()
            paint.color = if (font == KitFont.INVERTED) Color.WHITE else Color.BLACK
            paint.typeface = when (font) {
                KitFont.BODY -> Typeface.DEFAULT
                KitFont.MONO -> Typeface.MONOSPACE
                KitFont.INVERTED, KitFont.BOLD -> Typeface.DEFAULT_BOLD
            }
        }

        override fun text(value: String, x: Int, y: Int, size: Int, font: KitFont) {
            format(size, font)
            canvas.drawText(value, x.toFloat(), y.toFloat(), paint)
        }

        override fun confidential(value: CharArray, range: IntRange, x: Int, y: Int, size: Int) {
            format(size, KitFont.MONO)
            canvas.drawText(value, range.first, range.last - range.first + 1, x.toFloat(), y.toFloat(), paint)
        }

        override fun fill(x: Float, y: Float, width: Float, height: Float) {
            canvas.drawRect(x, y, x + width, y + height, ink)
        }
    }
}
