package net.zerotrust.sync

import java.net.SocketTimeoutException
import javax.net.ssl.SSLException
import org.json.JSONException

/** Only local strings and HTTP status codes are suitable for display. */
internal object RelayErrors {
    fun status(code: Int): String {
        val detail = when (code) {
            401 -> "未通过认证，请检查准入密钥与同步密钥"
            403 -> "拒绝访问，请核对当前节点的准入密钥和金库凭据"
            404 -> "未找到中继接口，请检查服务器地址"
            413 -> "快照过大，请减少数据后再试"
            429 -> "操作过于频繁，请稍后重试"
            507 -> "中继存储配额已满，请联系管理员"
            in 300..399 -> "已阻止重定向，请直接配置最终中继地址"
            else -> "中继服务异常，请稍后重试"
        }
        return "$detail (HTTP $code)"
    }

    fun connection(error: Exception): Exception = Exception(
        when (error) {
            is SocketTimeoutException -> "中继连接超时，请稍后重试"
            is SSLException -> "无法建立可信的 TLS 连接"
            is JSONException -> "中继返回的数据格式不正确"
            else -> "无法连接中继，请检查网络和服务器地址"
        }
    )
}
