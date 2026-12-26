package com.milife.app.network

import com.milife.app.security.BiometricVaultManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

/**
 * Lightweight Tailscale HTTPS client for `milife-server`.
 * Attaches the Keystore-backed device bearer token on every request.
 */
class MiLifeApiClient(private val vault: BiometricVaultManager) {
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
                val conn = (URL("$baseUrl$path").openConnection() as HttpURLConnection).apply {
                    requestMethod = method
                    connectTimeout = 15_000
                    readTimeout = 30_000
                    setRequestProperty("Accept", "application/json")
                    vault.getDeviceBearerToken()?.let { token ->
                        setRequestProperty("Authorization", "Bearer $token")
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
                    if (code !in 200..299) {
                        error("HTTP $code: $text")
                    }
                    text
                } finally {
                    conn.disconnect()
                }
            }
        }
}
