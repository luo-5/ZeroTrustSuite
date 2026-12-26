package net.zerotrust.ui.sync

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.net.URI
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.sync.SyncNamespace

internal data class KitMetadata(
    val scope: String,
    val date: String,
    val fingerprint: String,
    val relay: String
) {
    companion object {
        private val utc = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC)

        fun from(namespace: SyncNamespace, address: String, key: CharArray, time: Instant): KitMetadata {
            val scope = if (namespace == SyncNamespace.AUTHENTICATOR) "Authenticator" else "Secure Notes"
            val fingerprint = SyncKeyStore.deriveVaultId(key, namespace.wireValue).take(12)
            return KitMetadata(scope, utc.format(time), fingerprint, safeAddress(address))
        }

        fun safeAddress(address: String): String = runCatching {
            val uri = URI(address.trim())
            require(uri.scheme?.lowercase(Locale.ROOT) in setOf("http", "https"))
            val host = requireNotNull(uri.host).lowercase(Locale.ROOT)
            val port = if (uri.port > 0) ":${uri.port}" else ""
            val path = URI(uri.toASCIIString()).rawPath.orEmpty().substringBefore(';')
            val result = host + port + path
            if (result.length <= 93) result else result.take(90) + "..."
        }.getOrDefault("(not configured)")
    }
}

internal enum class KitFont { BODY, BOLD, MONO, INVERTED }

internal interface KitPage {
    fun text(value: String, x: Int, y: Int, size: Int, font: KitFont = KitFont.BODY)
    fun confidential(value: CharArray, range: IntRange, x: Int, y: Int, size: Int)
    fun fill(x: Float, y: Float, width: Float, height: Float)
}

internal class KitFormatException : IllegalArgumentException()

internal object EmergencyKitLayout {
    const val WIDTH = 595
    const val HEIGHT = 842
    private const val LEFT = 38
    private const val RIGHT = 557

    fun draw(
        page: KitPage,
        meta: KitMetadata,
        key: CharArray,
        relayKey: CharArray?,
        includeRelayKey: Boolean
    ) = with(page) {
        fill(38f, 38f, 30f, 30f)
        text("ZT", 45, 58, 13, KitFont.INVERTED)
        text("ZeroTrustSuite Emergency Recovery Kit", 80, 54, 21, KitFont.BOLD)
        text(meta.scope, 81, 70, 11, KitFont.BOLD)
        text(meta.date, 421, 70, 10, KitFont.MONO)
        fill(38f, 88f, 519f, 29f)
        text("机密  /  持有此单即可解密对应备份。请离线保存，不要拍照、上传或交给他人。", 50, 107, 11, KitFont.INVERTED)

        section("01", "金库标识", 148)
        text("Vault ID    ${meta.fingerprint}", 394, 148, 11, KitFont.MONO)
        text(meta.relay, LEFT, 170, 9, KitFont.MONO)
        rule(186)

        section("02", "同步密钥", 216)
        text("按原样输入全部字符，自动换行不计入密钥。", LEFT, 237, 11)
        drawSecret(key, 266, 39, 306, 6, 14)
        text("右侧二维码只包含同步密钥。", LEFT, 352, 10, KitFont.BOLD)
        text("请仅用离线、可信设备扫描。", LEFT, 368, 10)
        drawQr(key, 378f, 197f, 179f)
        rule(387)

        text("中继准入密钥", LEFT, 407, 11, KitFont.BOLD)
        if (includeRelayKey && relayKey != null && relayKey.isNotEmpty()) {
            drawSecret(relayKey, 426, LEFT, 519, 2, 10)
        } else {
            text("本单未列出。若节点要求准入密钥，请从单独保管的位置取回。", LEFT, 427, 10)
        }
        rule(453)

        section("03", "在 Android 上恢复", 482)
        step("1", "安装上方对应的应用，准备加密备份文件或确认原中继地址。", 508)
        step("2", "在同步备份中心设置此同步密钥。如从中继恢复，先检查地址并填写所需的准入密钥。", 530)
        step("3", "选择导入备份或拉取云端版本，核对内容后再同步。单篇独立口令需另行保管。", 552)
        rule(571)

        section("04", "NFC Shamir 分片卡", 600)
        text("恢复所需卡数  ______  /  ______", 383, 600, 10)
        text("仅记录卡片保管位置。使用同组卡片达到门限，按应用提示依次贴卡。", LEFT, 620, 10)
        rectangle(38, 632, 519, 56)
        text("位置 A", 49, 650, 9, KitFont.BOLD)
        text("位置 B", 49, 678, 9, KitFont.BOLD)
        rule(660)

        section("05", "在离线电脑上恢复", 718)
        text("在仓库目录运行以下命令，按提示输入同步密钥。明文只应保存到本地加密卷。", LEFT, 738, 10)
        text("python3 tools/zt_recovery_cli.py decrypt-backup backup.ztbak --out recovered", LEFT, 758, 10, KitFont.MONO)
        rule(777)
        text("ZeroTrustSuite    /    ${meta.scope}", LEFT, 797, 9, KitFont.BOLD)
        text("更换密钥后请重新生成恢复单。", 365, 797, 9)
        text("1 / 1", 529, 797, 9, KitFont.MONO)
    }

    private fun KitPage.section(number: String, title: String, y: Int) {
        text(number, LEFT, y, 12, KitFont.MONO)
        text(title, 64, y, 14, KitFont.BOLD)
    }

    private fun KitPage.step(index: String, text: String, y: Int) {
        rectangle(39, y - 10, 10, 10)
        text("$index.  $text", 60, y, 10)
    }

    private fun KitPage.rule(y: Int) = fill(LEFT.toFloat(), y.toFloat(), (RIGHT - LEFT).toFloat(), 0.8f)

    private fun KitPage.rectangle(x: Int, y: Int, width: Int, height: Int) {
        fill(x.toFloat(), y.toFloat(), width.toFloat(), 0.8f)
        fill(x.toFloat(), (y + height).toFloat(), width.toFloat(), 0.8f)
        fill(x.toFloat(), y.toFloat(), 0.8f, height.toFloat())
        fill((x + width - 1).toFloat(), y.toFloat(), 0.8f, height.toFloat())
    }

    private fun KitPage.drawSecret(value: CharArray, y: Int, x: Int, width: Int, maxLines: Int, maxSize: Int) {
        if (value.isEmpty() || value.size > 512 || value.any(Char::isISOControl)) throw KitFormatException()
        for (size in maxSize downTo 8) {
            val ranges = mutableListOf<IntRange>()
            var start = 0
            var units = 0
            var i = 0
            while (i < value.size) {
                val count = Character.charCount(Character.codePointAt(value, i))
                val next = if (value[i].code < 128) 1 else 2
                if ((units + next) * size * 0.64f > width) {
                    ranges.add(start until i)
                    start = i
                    units = 0
                }
                units += next
                i += count
            }
            ranges.add(start until i)
            if (ranges.size <= maxLines && (ranges.size - 1) * (size + 3) <= if (maxLines == 6) 70 else 14) {
                ranges.forEachIndexed { n, range -> confidential(value, range, x, y + n * (size + 3), size) }
                return
            }
        }
        throw KitFormatException()
    }

    fun <T> withQr(key: CharArray, consume: (BitMatrix) -> T): T {
        val matrix = QRCodeWriter().encode(
            String(key), BarcodeFormat.QR_CODE, 1, 1,
            mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8", EncodeHintType.MARGIN to 4,
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M
            )
        )
        return try {
            consume(matrix)
        } finally {
            matrix.clear()
        }
    }

    private fun KitPage.drawQr(key: CharArray, x: Float, y: Float, size: Float) = withQr(key) { qr ->
        val cell = size / qr.width
        for (row in 0 until qr.height) {
            var col = 0
            while (col < qr.width) {
                if (!qr[col, row]) {
                    col++
                    continue
                }
                val start = col
                while (col < qr.width && qr[col, row]) col++
                fill(x + cell * start, y + cell * row, cell * (col - start), cell)
            }
        }
    }
}
