package com.milife.app.network

import com.milife.app.security.BiometricVaultManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64

/**
 * Bridge contract implemented by the native Rust `milife-client-core` library (`cargo-ndk` / UniFFI)
 * for `MiLife PQT v1` (`ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519` + `XChaCha20-Poly1305`).
 */
interface PqTransportSessionBridge {
    fun serverFingerprint(): String
    fun handshakeInitJson(): String
    fun completeHandshake(ackJson: String): String
    fun sealInnerRequest(innerRequestJson: String): String
    fun openInnerResponse(encryptedFrameJson: String): String
}

interface PqTransportFactory {
    fun initiate(helloJson: String, expectedFingerprint: String?): PqTransportSessionBridge
}

/**
 * Tailscale HTTPS client for `milife-server` supporting application-layer Hybrid Post-Quantum
 * Transport (`MiLife PQT v1`). When a native `PqTransportFactory` (from `milife-client-core`)
 * is attached, all requests—including URIs, query strings, bearer tokens, and bodies—are sealed
 * inside `/api/v1/pqt/call` envelopes with automatic rekeying on session expiry.
 */
class MiLifeApiClient(
    private val vault: BiometricVaultManager,
    private val pqtFactory: PqTransportFactory? = null,
) {
    @Volatile
    private var activeSession: PqTransportSessionBridge? = null

    suspend fun get(path: String): Result<String> = request("GET", path, null)

    suspend fun post(path: String, jsonBody: String): Result<String> = request("POST", path, jsonBody)

    suspend fun patch(path: String, jsonBody: String): Result<String> = request("PATCH", path, jsonBody)

    suspend fun mediaExistsByBlake3(blake3Hex: String): Boolean {
        val resp = get("/api/v1/media/exists/$blake3Hex").getOrNull() ?: return false
        return resp.contains("\"exists\":true")
    }

    private suspend fun request(method: String, path: String, body: String?): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val baseUrl = vault.getHubUrl()
                require(BiometricVaultManager.isAllowedTailscaleUrl(baseUrl)) {
                    "Refusing to send credentials to non-Tailscale host: $baseUrl"
                }
                if (pqtFactory != null) {
                    try {
                        tunneledRequest(baseUrl, method, path, body)
                    } catch (e: PqtSessionExpiredException) {
                        activeSession = null
                        tunneledRequest(baseUrl, method, path, body)
                    }
                } else {
                    rawHttpRequest(baseUrl, method, path, body, includeBearer = true).second
                }
            }
        }

    private fun ensurePqtSession(baseUrl: String): PqTransportSessionBridge {
        activeSession?.let { return it }
        val factory = requireNotNull(pqtFactory)
        val (_, helloJson) = rawHttpRequest(baseUrl, "GET", "/api/v1/pqt/hello", null, includeBearer = false)
        val expectedFp = vault.getPinnedServerFingerprint()
        val session = factory.initiate(helloJson, expectedFp)
        val (_, ackJson) = rawHttpRequest(
            baseUrl,
            "POST",
            "/api/v1/pqt/handshake",
            session.handshakeInitJson(),
            includeBearer = false,
        )
        session.completeHandshake(ackJson)
        if (expectedFp == null) {
            vault.setPinnedServerFingerprint(session.serverFingerprint())
        }
        activeSession = session
        return session
    }

    private fun tunneledRequest(
        baseUrl: String,
        method: String,
        path: String,
        body: String?,
    ): String {
        val session = ensurePqtSession(baseUrl)
        val headers = JSONArray().apply {
            put(JSONArray().put("content-type").put("application/json"))
            vault.getDeviceBearerToken()?.let { token ->
                put(JSONArray().put("authorization").put("Bearer $token"))
            }
        }
        val bodyB64 = if (body != null) {
            Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        } else {
            ""
        }
        val innerReq = JSONObject()
            .put("method", method)
            .put("uri", path)
            .put("headers", headers)
            .put("body_b64", bodyB64)
            .toString()

        val sealedFrame = session.sealInnerRequest(innerReq)
        val (outerCode, outerResp) = rawHttpRequest(
            baseUrl,
            "POST",
            "/api/v1/pqt/call",
            sealedFrame,
            includeBearer = false,
            allowNon2xx = true,
        )
        if (outerCode == 401) {
            throw PqtSessionExpiredException("PQ session expired or evicted")
        }
        if (outerCode !in 200..299) {
            error("PQT gateway HTTP $outerCode: $outerResp")
        }

        val innerResp = JSONObject(session.openInnerResponse(outerResp))
        val status = innerResp.getInt("status")
        val decodedBody = Base64.getDecoder()
            .decode(innerResp.optString("body_b64", ""))
            .toString(Charsets.UTF_8)
        if (status !in 200..299) {
            error("HTTP $status: $decodedBody")
        }
        return decodedBody
    }

    private fun rawHttpRequest(
        baseUrl: String,
        method: String,
        path: String,
        body: String?,
        includeBearer: Boolean,
        allowNon2xx: Boolean = false,
    ): Pair<Int, String> {
        val conn = (URL("$baseUrl$path").openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("Accept", "application/json")
            if (includeBearer) {
                vault.getDeviceBearerToken()?.let { token ->
                    setRequestProperty("Authorization", "Bearer $token")
                }
            }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                OutputStreamWriter(outputStream, Charsets.UTF_8).use { it.write(body) }
            }
        }
        try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.let {
                BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { r -> r.readText() }
            } ?: ""
            if (!allowNon2xx && code !in 200..299) {
                error("HTTP $code: $text")
            }
            return code to text
        } finally {
            conn.disconnect()
        }
    }

    private class PqtSessionExpiredException(message: String) : Exception(message)
}
