package net.zerotrust.sync

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.util.Locale

internal data class CapturedHttpRequest(
    val method: String,
    val path: String,
    val target: String,
    val headers: Map<String, String>,
    val body: String
)

internal sealed interface TestServerResponse {
    data class Fixed(
        val status: Int,
        val statusText: String = when (status) {
            200 -> "OK"
            302 -> "Found"
            404 -> "Not Found"
            else -> "Error"
        },
        val headers: Map<String, String> = mapOf("Content-Type" to "application/json; charset=utf-8"),
        val body: ByteArray = ByteArray(0)
    ) : TestServerResponse

    data class ChunkedStream(
        val status: Int = 200,
        val headers: Map<String, String> = mapOf("Content-Type" to "application/json"),
        val streamWriter: (OutputStream) -> Unit
    ) : TestServerResponse
}

internal class LoopbackRelayTestServer(
    private val handler: (CapturedHttpRequest) -> TestServerResponse
) : Closeable {
    private val serverSocket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    val port: Int = serverSocket.localPort
    private val worker = Thread {
        while (!serverSocket.isClosed) {
            val client = try {
                serverSocket.accept()
            } catch (_: SocketException) {
                break
            } catch (_: Exception) {
                continue
            }
            client.use { sock ->
                try {
                    val input = BufferedInputStream(sock.getInputStream())
                    val headerBuf = StringBuilder()
                    while (true) {
                        val cur = input.read()
                        if (cur == -1) break
                        headerBuf.append(cur.toChar())
                        val len = headerBuf.length
                        if (len >= 4 &&
                            headerBuf[len - 4] == '\r' &&
                            headerBuf[len - 3] == '\n' &&
                            headerBuf[len - 2] == '\r' &&
                            headerBuf[len - 1] == '\n'
                        ) {
                            break
                        }
                    }
                    if (headerBuf.isEmpty()) return@use
                    val lines = headerBuf.toString().split("\r\n")
                    val reqLine = lines.firstOrNull().orEmpty().split(" ")
                    val method = reqLine.getOrElse(0) { "GET" }
                    val target = reqLine.getOrElse(1) { "/" }
                    val path = target.substringBefore('?')
                    val headers = HashMap<String, String>()
                    for (line in lines.drop(1)) {
                        val idx = line.indexOf(':')
                        if (idx > 0) {
                            headers[line.substring(0, idx).trim().lowercase(Locale.US)] =
                                line.substring(idx + 1).trim()
                        }
                    }
                    val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
                    val bodyBytes = ByteArray(contentLength)
                    var read = 0
                    while (read < contentLength) {
                        val n = input.read(bodyBytes, read, contentLength - read)
                        if (n <= 0) break
                        read += n
                    }
                    val response = handler(
                        CapturedHttpRequest(
                            method = method,
                            path = path,
                            target = target,
                            headers = headers,
                            body = String(bodyBytes, 0, read, Charsets.UTF_8)
                        )
                    )
                    val out = sock.getOutputStream()
                    when (response) {
                        is TestServerResponse.Fixed -> {
                            val head = buildString {
                                append("HTTP/1.1 ").append(response.status).append(' ').append(response.statusText).append("\r\n")
                                response.headers.forEach { (k, v) ->
                                    append(k).append(": ").append(v).append("\r\n")
                                }
                                append("Content-Length: ").append(response.body.size).append("\r\n")
                                append("Connection: close\r\n\r\n")
                            }.toByteArray(Charsets.US_ASCII)
                            out.write(head)
                            if (response.body.isNotEmpty()) {
                                out.write(response.body)
                            }
                            out.flush()
                        }
                        is TestServerResponse.ChunkedStream -> {
                            val head = buildString {
                                append("HTTP/1.1 ").append(response.status).append(" OK\r\n")
                                response.headers.forEach { (k, v) ->
                                    append(k).append(": ").append(v).append("\r\n")
                                }
                                append("Transfer-Encoding: chunked\r\n")
                                append("Connection: close\r\n\r\n")
                            }.toByteArray(Charsets.US_ASCII)
                            out.write(head)
                            out.flush()
                            response.streamWriter(out)
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }
    }.apply {
        isDaemon = true
        start()
    }

    override fun close() {
        runCatching { serverSocket.close() }
        runCatching { worker.join(1000) }
    }

    companion object {
        fun writeChunk(out: OutputStream, bytes: ByteArray) {
            if (bytes.isEmpty()) return
            out.write((Integer.toHexString(bytes.size) + "\r\n").toByteArray(Charsets.US_ASCII))
            out.write(bytes)
            out.write("\r\n".toByteArray(Charsets.US_ASCII))
        }
    }
}
