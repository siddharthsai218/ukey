package org.ukey.net

import android.content.Context
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.io.BufferedReader
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONObject
import org.ukey.BridgeState
import org.ukey.ConnectionPhase
import org.ukey.ConnectionSnapshot
import org.ukey.Protocol

internal class DaemonClient(
    context: Context,
    private val seed: Endpoint,
    private val lastVerified: Endpoint?,
    private val discover: Boolean,
    private val usb: Boolean,
    private val fingerprint: String,
    private val deviceTokenProvider: () -> String?,
    private val pairingPinProvider: () -> String?,
    private val onTokenReceived: (String) -> Unit,
    private val onAuthFailed: (String) -> Unit,
    private val onVerifiedEndpoint: (Endpoint) -> Unit,
    private val onMessage: suspend (String, JsonWire) -> Unit,
) : Closeable {
    @Volatile private var socket: Socket? = null
    @Volatile private var closed = false
    private var heartbeat = false
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val discovery = if (discover) LaptopDiscovery(context) else null
    private val wifi = if (usb) null else WifiConnection(context) { lost ->
        if (lost) closeSocket()
        wake.trySend(Unit)
    }

    suspend fun run() {
        var previous = lastVerified
        var backoffMs = INITIAL_BACKOFF_MS
        wifi?.start()
        try {
            while (currentCoroutineContext().isActive && !closed) {
                try {
                    val (endpoint, wire) = coroutineScope {
                        val scan = async { discovery?.candidates(fingerprint).orEmpty() }
                        try {
                            val preferred = if (discover) listOfNotNull(previous, seed) else listOf(seed)
                            connectFirst(preferred, { scan.await() }, ::authenticate)
                        } finally {
                            scan.cancel()
                        }
                    }
                    previous = endpoint
                    onVerifiedEndpoint(endpoint)
                    setStatus(ConnectionPhase.CONNECTED, endpoint, "Ready for biometric requests")
                    backoffMs = INITIAL_BACKOFF_MS
                    serve(wire)
                    setStatus(ConnectionPhase.DISCONNECTED, endpoint, "Laptop disconnected")
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (rejected: AuthenticationRejected) {
                    setStatus(ConnectionPhase.DISCONNECTED, seed, rejected.message)
                    return
                } catch (exc: Exception) {
                    val detail = when {
                        exc is javax.net.ssl.SSLHandshakeException ->
                            "Laptop certificate did not match or TLS failed. Check the laptop invitation."
                        discover -> "Laptop unavailable. Check Wi-Fi or try the manual address or USB."
                        else -> exc.message ?: "Laptop unavailable"
                    }
                    setStatus(ConnectionPhase.DISCONNECTED, seed, detail)
                } finally {
                    closeSocket()
                    if (!closed) BridgeState.cancelPending("connection_closed")
                }
                if (closed) break
                withTimeoutOrNull(backoffMs + Random.nextLong(251)) { wake.receiveCatching() }
                backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
            }
        } finally {
            wifi?.close()
        }
    }

    private fun setStatus(phase: ConnectionPhase, endpoint: Endpoint, detail: String?) {
        if (!closed) BridgeState.setConnection(ConnectionSnapshot(phase, endpoint.host, endpoint.port, detail))
    }

    private suspend fun authenticate(endpoint: Endpoint): JsonWire {
        currentCoroutineContext().ensureActive()
        if (closed) throw CancellationException("Stopped")
        setStatus(ConnectionPhase.CONNECTING, endpoint, "Checking the laptop certificate")
        val raw = Socket()
        synchronized(this) {
            if (closed) {
                raw.close()
                throw CancellationException("Stopped")
            }
            socket = raw
        }
        try {
            val network = wifi?.network?.takeUnless {
                endpoint.host in setOf("127.0.0.1", "localhost", "::1")
            }
            network?.bindSocket(raw)
            val address = if (network != null) InetSocketAddress(network.getByName(endpoint.host), endpoint.port)
                else InetSocketAddress(endpoint.host, endpoint.port)
            raw.connect(address, CONNECT_TIMEOUT_MS)
            raw.tcpNoDelay = true
            raw.keepAlive = true
            val tls = PinnedTls.wrap(raw, endpoint.host, endpoint.port, fingerprint)
            tls.soTimeout = CONNECT_TIMEOUT_MS
            tls.startHandshake()
            // Fetch credentials only after the leaf certificate matches the trusted invitation.
            val wire = JsonWire(tls.inputStream, tls.outputStream)
            val token = deviceTokenProvider()
            val pin = pairingPinProvider()
            val model = android.os.Build.MODEL ?: "Android Phone"
            if (!token.isNullOrBlank()) {
                wire.writeMessage(Protocol.authRequest(token, model))
            } else if (!pin.isNullOrBlank()) {
                wire.writeMessage(Protocol.pairRequest(pin, model))
            } else {
                throw AuthenticationRejected("Pair again with an invitation from your laptop.")
            }
            val response = wire.readMessage() ?: throw IOException("Laptop disconnected during authentication")
            val result = Protocol.parseHandshakeResponse(response)
            if (!result.success) {
                onAuthFailed(result.error ?: "unauthorized")
                throw AuthenticationRejected("Laptop rejected this phone. Request a new pairing invitation.")
            }
            if (token.isNullOrBlank()) {
                val issued = result.token ?: throw AuthenticationRejected("Laptop did not issue a pairing token.")
                onTokenReceived(issued)
            }
            heartbeat = result.heartbeat && !usb
            tls.soTimeout = 0
            return wire
        } catch (failure: Exception) {
            closeSocket()
            throw failure
        }
    }

    override fun close() {
        synchronized(this) { closed = true }
        closeSocket()
        wake.close()
    }

    private suspend fun serve(wire: JsonWire) = coroutineScope {
        val incoming = Channel<String>(capacity = 1)
        val lastRead = AtomicLong(System.nanoTime())
        val probe = if (heartbeat) launch {
            while (isActive) {
                delay(4_000)
                val before = lastRead.get()
                if (System.nanoTime() - before < 4_000_000_000L) continue
                wire.writeMessage(JSONObject().put("ping", before).toString())
                delay(3_000)
                if (lastRead.get() == before) {
                    closeSocket()
                    break
                }
            }
        } else null
        val handler = launch {
            for (message in incoming) {
                onMessage(message, wire)
            }
        }

        try {
            while (isActive) {
                val message = wire.readMessage() ?: break
                lastRead.set(System.nanoTime())
                if (heartbeat && JSONObject(message).has("pong")) continue
                incoming.send(message)
            }
        } finally {
            probe?.cancel()
            incoming.close()
            handler.cancel()
            if (!closed) BridgeState.cancelPending("connection_closed")
        }
    }

    @Synchronized private fun closeSocket() {
        val current = socket
        socket = null
        try {
            current?.close()
        } catch (_: IOException) {
            // Nothing useful to do during teardown.
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 2_500
        private const val INITIAL_BACKOFF_MS = 1_000L
        private const val MAX_BACKOFF_MS = 5_000L
    }
}

class JsonWire(
    input: InputStream,
    output: OutputStream,
) {
    private enum class Framing {
        LINE,
        LENGTH_PREFIXED,
    }

    private val buffered = BufferedInputStream(input, BUFFER_SIZE)
    private val bufferedOutput = BufferedOutputStream(output, BUFFER_SIZE)
    private val writeLock = Any()
    private var framing: Framing? = null
    private var lineReader: BufferedReader? = null
    private var inputStream: InputStream? = null

    fun readMessage(): String? {
        return when (framing ?: detectFraming()) {
            Framing.LINE -> readLine()
            Framing.LENGTH_PREFIXED -> readFrame()
        }
    }

    fun writeMessage(message: String) {
        val payload = message.toByteArray(Charsets.UTF_8)
        require(payload.size <= MAX_MESSAGE_BYTES) { "response is too large" }

        synchronized(writeLock) {
            when (framing ?: Framing.LINE) {
                Framing.LINE -> {
                    bufferedOutput.write(payload)
                    bufferedOutput.write('\n'.code)
                }
                Framing.LENGTH_PREFIXED -> {
                    bufferedOutput.write(
                        byteArrayOf(
                            (payload.size ushr 24).toByte(),
                            (payload.size ushr 16).toByte(),
                            (payload.size ushr 8).toByte(),
                            payload.size.toByte(),
                        ),
                    )
                    bufferedOutput.write(payload)
                }
            }
            bufferedOutput.flush()
        }
    }

    private fun detectFraming(): Framing {
        buffered.mark(8)
        val first = buffered.read()
        if (first == -1) {
            throw EOFException("daemon closed the connection")
        }

        if (first == '{'.code || first == '\n'.code || first == '\r'.code ||
            first == ' '.code || first == '\t'.code
        ) {
            buffered.reset()
            return finishDetection(Framing.LINE)
        }

        val second = buffered.read()
        val third = buffered.read()
        val fourth = buffered.read()
        if (second == -1 || third == -1 || fourth == -1) {
            throw IOException("truncated length-prefixed frame header")
        }
        val length = (first shl 24) or (second shl 16) or (third shl 8) or fourth
        if (length !in 1..MAX_MESSAGE_BYTES) {
            throw IOException("invalid length-prefixed frame length: $length")
        }
        val firstPayloadByte = buffered.read()
        if (firstPayloadByte == -1) {
            throw EOFException("truncated length-prefixed frame")
        }
        if (firstPayloadByte != '{'.code && firstPayloadByte != ' '.code &&
            firstPayloadByte != '\t'.code && firstPayloadByte != '\r'.code &&
            firstPayloadByte != '\n'.code
        ) {
            throw IOException("unsupported daemon framing (expected JSON)")
        }

        buffered.reset()
        return finishDetection(Framing.LENGTH_PREFIXED)
    }

    private fun finishDetection(selected: Framing): Framing {
        framing = selected
        if (selected == Framing.LINE) {
            lineReader = BufferedReader(InputStreamReader(buffered, Charsets.UTF_8))
        } else {
            inputStream = buffered
        }
        return selected
    }

    private fun readLine(): String? {
        val reader = lineReader ?: error("line reader is not initialized")
        while (true) {
            val line = reader.readLine() ?: return null
            if (line.isBlank()) {
                continue
            }
            if (line.length > MAX_MESSAGE_BYTES) {
                throw IOException("newline-delimited JSON message is too large")
            }
            return line
        }
    }

    private fun readFrame(): String? {
        val stream = inputStream ?: error("frame input is not initialized")
        consumeOptionalSeparators(stream)
        val header = ByteArray(4)
        if (!readFully(stream, header, allowCleanEof = true)) {
            return null
        }
        val length = ((header[0].toInt() and 0xff) shl 24) or
            ((header[1].toInt() and 0xff) shl 16) or
            ((header[2].toInt() and 0xff) shl 8) or
            (header[3].toInt() and 0xff)
        if (length !in 1..MAX_MESSAGE_BYTES) {
            throw IOException("invalid length-prefixed frame length: $length")
        }
        val payload = ByteArray(length)
        if (!readFully(stream, payload, allowCleanEof = false)) {
            throw EOFException("truncated length-prefixed frame")
        }
        return String(payload, Charsets.UTF_8)
    }

    private fun consumeOptionalSeparators(stream: InputStream) {
        while (true) {
            stream.mark(1)
            val value = stream.read()
            if (value == -1) {
                return
            }
            if (value == '\r'.code || value == '\n'.code || value == ' '.code || value == '\t'.code) {
                continue
            }
            stream.reset()
            return
        }
    }

    private fun readFully(
        stream: InputStream,
        target: ByteArray,
        allowCleanEof: Boolean,
    ): Boolean {
        var offset = 0
        while (offset < target.size) {
            val read = stream.read(target, offset, target.size - offset)
            if (read == -1) {
                if (offset == 0 && allowCleanEof) {
                    return false
                }
                throw EOFException("unexpected end of stream")
            }
            offset += read
        }
        return true
    }

    companion object {
        private const val BUFFER_SIZE = 16 * 1024
        private const val MAX_MESSAGE_BYTES = 1024 * 1024
    }
}
