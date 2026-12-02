package org.ukey

import org.json.JSONException
import org.json.JSONObject
import org.ukey.crypto.CredentialException
import org.ukey.crypto.CredentialInfo
import org.ukey.crypto.Hex

class ProtocolException(message: String) : Exception(message)

data class SignerRequest(
    val id: Number,
    val action: String,
    val rpId: String,
    val clientHash: ByteArray?,
    val credId: ByteArray?,
    val digest: ByteArray?,
    val authData: ByteArray?,
    val aaguid: ByteArray?,
    val counter: Long?,
) {
    val taskId: Long
        get() = id.toLong()

    val actionLabel: String
        get() = when (action) {
            "make_credential" -> "Register"
            "get_assertion" -> "Assertion"
            "attest" -> "Attestation"
            else -> action
        }
}

object Protocol {
    private const val MAX_RP_ID_BYTES = 255
    private const val MAX_ERROR_LENGTH = 500

    fun parse(raw: String): SignerRequest {
        val json = try {
            JSONObject(raw)
        } catch (exc: JSONException) {
            throw ProtocolException("invalid_json: ${exc.message ?: "malformed JSON"}")
        }

        val id = json.opt("id")
        if (id !is Number || id is Double || id is Float) {
            throw ProtocolException("invalid_request: id must be an integer")
        }

        val action = json.opt("action")
        if (action !is String || action.isBlank()) {
            throw ProtocolException("invalid_request: action must be a non-empty string")
        }

        val rpId = parseRpId(json)
        if (action !in setOf("make_credential", "get_assertion")) {
            throw ProtocolException("unsupported_action")
        }
        val clientHash = parseHex(requireField(json, "client_hash"), "client_hash", 32)
        val enrolling = action == "make_credential"
        val credId = if (enrolling) null else parseHex(requireField(json, "cred_id"), "cred_id", 32)
        val digest = if (enrolling) null else parseHex(requireField(json, "digest"), "digest", 32)
        val authData = if (enrolling) null else parseHex(requireField(json, "auth_data"), "auth_data", 37)
        val aaguid = if (enrolling) parseHex(requireField(json, "aaguid"), "aaguid", 16) else null
        val counter = if (enrolling) {
            val n = requireField(json, "sign_count")
            if ((n !is Int && n !is Long) || (n as Number).toLong() !in 0..0xffffffffL) {
                throw ProtocolException("invalid_request: invalid counter")
            }
            n.toLong()
        } else null
        return SignerRequest(
            id = id,
            action = action,
            rpId = rpId,
            clientHash = clientHash,
            credId = credId,
            digest = digest,
            authData = authData,
            aaguid = aaguid,
            counter = counter,
        )
    }

    fun credentialResponse(id: Number, info: CredentialInfo, sig: ByteArray): String =
        JSONObject()
            .put("id", id)
            .put("verified", true)
            .put("raw_sig", Hex.encode(sig))
            .put("pub_key_x", Hex.encode(info.x))
            .put("pub_key_y", Hex.encode(info.y))
            .put("cred_id", Hex.encode(info.credId))
            .toString()

    fun signatureResponse(id: Number, rawSignature: ByteArray, publicKey: java.security.interfaces.ECPublicKey): String {
        require(rawSignature.size == 64) { "raw signature must be 64 bytes" }
        return JSONObject()
            .put("id", id)
            .put("verified", true)
            .put("pub_key_x", Hex.encode(org.ukey.crypto.EcUtil.coordinate32(publicKey.w.affineX)))
            .put("pub_key_y", Hex.encode(org.ukey.crypto.EcUtil.coordinate32(publicKey.w.affineY)))
            .put("raw_sig", Hex.encode(rawSignature))
            .toString()
    }

    fun errorResponse(id: Any?, message: String): String {
        val clean = message
            .replace('\n', ' ')
            .replace('\r', ' ')
            .replace('\t', ' ')
            .take(MAX_ERROR_LENGTH)
            .ifBlank { "operation_failed" }
        return JSONObject()
            .put("id", id ?: JSONObject.NULL)
            .put("error", clean)
            .toString()
    }

    fun pairRequest(pin: String, deviceName: String): String =
        JSONObject()
            .put("action", "pair")
            .put("pin", pin.trim())
            .put("device_name", deviceName)
            .toString()

    fun authRequest(token: String, deviceName: String): String =
        JSONObject()
            .put("action", "auth")
            .put("token", token.trim())
            .put("device_name", deviceName)
            .toString()

    data class HandshakeResult(
        val success: Boolean,
        val heartbeat: Boolean = false,
        val token: String? = null,
        val error: String? = null,
    )

    fun parseHandshakeResponse(raw: String): HandshakeResult {
        val json = try {
            JSONObject(raw)
        } catch (_: JSONException) {
            return HandshakeResult(success = false, error = "Malformed response")
        }
        val status = json.optString("status")
        return if (status == "ok") {
            HandshakeResult(
                success = true,
                heartbeat = json.optBoolean("heartbeat", false),
                token = json.optString("token").takeIf { it.isNotBlank() },
            )
        } else {
            HandshakeResult(
                success = false,
                error = json.optString("error", "unauthorized"),
            )
        }
    }

    fun describeError(error: Throwable): String = when (error) {
        is ProtocolException -> error.message ?: "invalid_request"
        is CredentialException -> error.message ?: "credential_error"
        else -> {
            val message = error.message ?: "operation failed"
            "${error.javaClass.simpleName}: $message"
        }
    }

    fun extractId(raw: String): Number? {
        return try {
            val value = JSONObject(raw).opt("id")
            if (value is Number && value !is Double && value !is Float) value else null
        } catch (_: JSONException) {
            null
        }
    }

    private fun parseRpId(json: JSONObject): String {
        val value = json.opt("rp_id")
        if (value !is String || value.isBlank()) {
            throw ProtocolException("invalid_request: rp_id must be a non-empty string")
        }
        if (value.toByteArray(Charsets.UTF_8).size > MAX_RP_ID_BYTES) {
            throw ProtocolException("invalid_request: rp_id is longer than 255 bytes")
        }
        if (value.any { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() }) {
            throw ProtocolException("invalid_request: rp_id contains control characters")
        }
        return value
    }

    private fun parseHex(value: Any?, field: String, expectedBytes: Int): ByteArray {
        if (value !is String) {
            throw ProtocolException("invalid_request: $field must be a hex string")
        }
        if (value.length != expectedBytes * 2) {
            throw ProtocolException(
                "invalid_request: $field must be ${expectedBytes * 2} hex characters",
            )
        }
        return try {
            Hex.decode(value)
        } catch (exc: IllegalArgumentException) {
            throw ProtocolException("invalid_request: $field is not valid hex")
        }
    }

    private fun requireField(json: JSONObject, field: String): Any {
        if (!json.has(field) || json.isNull(field)) {
            throw ProtocolException("invalid_request: $field is required")
        }
        return json.get(field)
    }
}
