package org.bridgelink.mobile.android.net

import org.bridgelink.mobile.android.crypto.BridgeCrypto
import org.json.JSONArray
import org.json.JSONObject
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64

const val PROTOCOL_VERSION = 1
const val MAX_FRAME_SIZE = 16 * 1024 * 1024 // 16 MiB cap
const val DEFAULT_PORT = 47210
const val ALPN_PROTOCOL_ID = "bridgelink-v1"

class ProtocolException(message: String, cause: Throwable? = null) : IOException(message, cause)

enum class EnvelopeType(val code: Int) {
    UNSPECIFIED(0),
    REQUEST(1),
    RESPONSE(2),
    EVENT(3),
    STREAM_OPEN(4),
    STREAM_CHUNK(5),
    STREAM_CLOSE(6),
    STREAM_ACK(7),
    HEARTBEAT_PING(8),
    HEARTBEAT_PONG(9),
    ERROR(10);

    companion object {
        fun fromCode(code: Int): EnvelopeType =
            values().firstOrNull { it.code == code } ?: UNSPECIFIED
    }
}

enum class FeatureDomain(val code: Int) {
    UNSPECIFIED(0),
    CORE(1),
    DEVICE_INFO(2),
    PERMISSIONS(3),
    NOTIFICATIONS(4),
    MESSAGING(5),
    CALLING(6),
    CONTACTS(7),
    MEDIA_CONTROL(8),
    PHOTOS(9),
    FILES(10),
    FILE_TRANSFER(11),
    SHARED_CONTENT(12),
    SCREEN_MIRRORING(13),
    APP_REMOTING(14),
    CAMERA_WEBCAM(15),
    HOTSPOT(16),
    CONTINUITY(17),
    RING_MY_PHONE(18),
    REMOTE_CONTROL(19),
    DIAGNOSTICS(20);

    companion object {
        fun fromCode(code: Int): FeatureDomain =
            values().firstOrNull { it.code == code } ?: UNSPECIFIED
    }
}

enum class ScenarioResult(val code: Int) {
    OK(0),
    UNSUPPORTED(1),
    PERMISSION_DENIED(2),
    USER_DISABLED(3),
    OFFLINE(4),
    TIMEOUT(5),
    AUTH_FAILED(6),
    RATE_LIMITED(7),
    INVALID_ARGUMENT(8),
    NOT_FOUND(9),
    STORAGE_FULL(10),
    PATH_REJECTED(11),
    CODEC_UNAVAILABLE(12),
    BLUETOOTH_UNAVAILABLE(13),
    WIFI_REQUIRED(14),
    BUSY(15),
    CANCELLED(16),
    INTERNAL_ERROR(17);

    companion object {
        fun fromCode(code: Int): ScenarioResult =
            values().firstOrNull { it.code == code } ?: INTERNAL_ERROR
    }
}

data class Envelope(
    val domain: FeatureDomain,
    val command: String,
    val payload: JSONObject = JSONObject(),
    val type: EnvelopeType = EnvelopeType.EVENT,
    var messageId: Long = 0L,
    val replyToId: Long = 0L,
    val protocolVersion: Int = PROTOCOL_VERSION,
    val timestampUnixMs: Long = System.currentTimeMillis(),
    val headers: Map<String, String> = emptyMap(),
    val binaryPayloadB64: String? = null,
) {
    fun toBytes(): ByteArray {
        val doc = JSONObject().apply {
            put("v", protocolVersion)
            put("id", messageId)
            put("reply_to", replyToId)
            put("type", type.code)
            put("domain", domain.code)
            put("cmd", command)
            put("ts", timestampUnixMs)
            put("payload", payload)
            put("headers", JSONObject().also { h ->
                headers.forEach { (k, v) -> h.put(k, v) }
            })
            if (binaryPayloadB64 != null) {
                put("bin", binaryPayloadB64)
            }
        }
        return doc.toString().toByteArray(Charsets.UTF_8)
    }

    fun getBinaryBytes(): ByteArray =
        if (binaryPayloadB64.isNullOrEmpty()) ByteArray(0) else Base64.getDecoder().decode(binaryPayloadB64)

    companion object {
        fun fromBytes(data: ByteArray): Envelope {
            val doc = try {
                JSONObject(String(data, Charsets.UTF_8))
            } catch (exc: Exception) {
                throw ProtocolException("Invalid envelope JSON: ${exc.message}", exc)
            }
            val headersObj = doc.optJSONObject("headers")
            val headersMap = mutableMapOf<String, String>()
            if (headersObj != null) {
                val keys = headersObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    headersMap[k] = headersObj.optString(k, "")
                }
            }
            val bin = if (doc.has("bin") && !doc.isNull("bin")) doc.optString("bin") else null
            return Envelope(
                protocolVersion = doc.optInt("v", PROTOCOL_VERSION),
                messageId = doc.optLong("id", 0L),
                replyToId = doc.optLong("reply_to", 0L),
                type = EnvelopeType.fromCode(doc.optInt("type", 0)),
                domain = FeatureDomain.fromCode(doc.optInt("domain", 0)),
                command = doc.optString("cmd", ""),
                timestampUnixMs = doc.optLong("ts", 0L),
                payload = doc.optJSONObject("payload") ?: JSONObject(),
                headers = headersMap,
                binaryPayloadB64 = bin,
            )
        }

        fun makeError(
            code: ScenarioResult,
            message: String,
            replyToId: Long = 0L,
            retryable: Boolean = false,
        ): Envelope = Envelope(
            type = EnvelopeType.ERROR,
            domain = FeatureDomain.CORE,
            command = "error",
            replyToId = replyToId,
            payload = JSONObject().apply {
                put("code", code.name)
                put("code_num", code.code)
                put("message", message)
                put("retryable", retryable)
            },
        )
    }
}

data class PairingPayload(
    val version: Int,
    val token: ByteArray,
    val publicKeySpkiB64: String,
    val endpoints: List<String>,
    val deviceName: String,
    val osFamily: String,
    val expiresAtEpochSec: Long,
    val btAddress: String = "",
)

object BridgeProtocol {
    private fun readExact(input: InputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buf, offset, count - offset)
            if (read < 0) throw EOFException("Stream closed while reading frame")
            offset += read
        }
        return buf
    }

    fun readFrame(input: InputStream): ByteArray {
        val header = readExact(input, 4)
        val length = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN).int
        if (length < 0 || length > MAX_FRAME_SIZE) {
            throw ProtocolException("Declared frame length exceeds cap: $length")
        }
        if (length == 0) return ByteArray(0)
        return readExact(input, length)
    }

    fun writeFrame(output: OutputStream, data: ByteArray) {
        if (data.size > MAX_FRAME_SIZE) {
            throw ProtocolException("Frame exceeds maximum size (${data.size} > $MAX_FRAME_SIZE)")
        }
        val header = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(data.size).array()
        output.write(header)
        output.write(data)
        output.flush()
    }

    /** Parse bridgelink://pair?d=... matching Python core/bridgelink_core/pairing.py. */
    fun parsePairingUri(uriString: String, expectedScheme: String = "bridgelink"): PairingPayload {
        val uri = URI(uriString.trim())
        if (uri.scheme != expectedScheme) {
            throw IllegalArgumentException("Unexpected pairing scheme: ${uri.scheme}")
        }
        val rawQuery = uri.rawQuery ?: throw IllegalArgumentException("Pairing URI missing query")
        var dataParam: String? = null
        for (pair in rawQuery.split("&")) {
            val idx = pair.indexOf('=')
            if (idx <= 0) continue
            val key = URLDecoder.decode(pair.substring(0, idx), "UTF-8")
            if (key == "d") {
                dataParam = URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                break
            }
        }
        val encoded = dataParam ?: throw IllegalArgumentException("Pairing URI missing payload parameter 'd'")
        val doc = JSONObject(String(BridgeCrypto.b64d(encoded), Charsets.UTF_8))
        val version = doc.optInt("v", -1)
        if (version != 1) {
            throw IllegalArgumentException("Unsupported pairing version: $version")
        }
        for (required in listOf("token", "pk", "ep", "exp")) {
            if (!doc.has(required)) {
                throw IllegalArgumentException("Pairing payload missing field: $required")
            }
        }
        val epArr: JSONArray = doc.getJSONArray("ep")
        val endpoints = MutableList(epArr.length()) { i -> epArr.getString(i) }
        return PairingPayload(
            version = version,
            token = BridgeCrypto.b64d(doc.getString("token")),
            publicKeySpkiB64 = doc.getString("pk"),
            endpoints = endpoints,
            deviceName = doc.optString("name", "Linux Desktop"),
            osFamily = doc.optString("os", "linux"),
            expiresAtEpochSec = doc.getLong("exp"),
            btAddress = doc.optString("bt", ""),
        )
    }

    /** Split "host:port" or "[ipv6]:port" into (host, port). */
    fun parseEndpoint(endpoint: String, fallbackPort: Int = DEFAULT_PORT): Pair<String, Int> {
        val trimmed = endpoint.trim()
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close > 1) {
                val host = trimmed.substring(1, close)
                val port = if (close + 1 < trimmed.length && trimmed[close + 1] == ':') {
                    trimmed.substring(close + 2).toIntOrNull() ?: fallbackPort
                } else {
                    fallbackPort
                }
                return host to port
            }
        }
        val colon = trimmed.lastIndexOf(':')
        return if (colon > 0 && trimmed.indexOf(':') == colon) {
            val host = trimmed.substring(0, colon)
            val port = trimmed.substring(colon + 1).toIntOrNull() ?: fallbackPort
            host to port
        } else {
            trimmed to fallbackPort
        }
    }
}
