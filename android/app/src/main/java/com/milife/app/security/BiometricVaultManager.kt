package com.milife.app.security

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.SecureRandom
import java.util.Base64

/**
 * Stores the Tailscale hub base URL, per-device bearer token, and local offline-cache
 * symmetric key inside Android Keystore-backed [EncryptedSharedPreferences].
 *
 * Plaintext secrets are never written to unencrypted SharedPreferences or backed up to cloud
 * (`android:allowBackup="false"` in AndroidManifest.xml).
 */
class BiometricVaultManager(context: Context) {
    private val masterKey: MasterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs: SharedPreferences = EncryptedSharedPreferences.create(
        context,
        "milife_keystore_vault",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    fun getHubUrl(): String = prefs.getString(KEY_HUB_URL, DEFAULT_HUB_URL) ?: DEFAULT_HUB_URL

    fun setHubUrl(url: String) {
        val trimmed = url.trim().trimEnd('/')
        require(isAllowedTailscaleUrl(trimmed)) {
            "Hub URL must use HTTPS on a Tailscale .ts.net or 100.64.0.0/10 host"
        }
        prefs.edit().putString(KEY_HUB_URL, trimmed).apply()
    }

    fun getDeviceBearerToken(): String? = prefs.getString(KEY_BEARER_TOKEN, null)

    fun setDeviceBearerToken(token: String) {
        prefs.edit().putString(KEY_BEARER_TOKEN, token.trim()).apply()
    }

    fun getSyncCursor(): Long = prefs.getLong(KEY_SYNC_CURSOR, 0L)

    fun setSyncCursor(cursor: Long) {
        prefs.edit().putLong(KEY_SYNC_CURSOR, cursor).apply()
    }

    /**
     * Returns the pinned server `ML-DSA-65 + Ed25519` BLAKE3 identity fingerprint (TOFU),
     * protecting against active MITM attacks during `MiLife PQT v1` handshakes.
     */
    fun getPinnedServerFingerprint(): String? = prefs.getString(KEY_SERVER_FINGERPRINT, null)

    fun setPinnedServerFingerprint(fingerprintBlake3: String) {
        prefs.edit().putString(KEY_SERVER_FINGERPRINT, fingerprintBlake3.trim()).apply()
    }

    fun clearPinnedServerFingerprint() {
        prefs.edit().remove(KEY_SERVER_FINGERPRINT).apply()
    }

    /**
     * Returns or lazily generates a 256-bit device-local key used by `milife-client-core`
     * to encrypt offline cached records and the offline mutation outbox with XChaCha20-Poly1305.
     */
    fun getOrCreateLocalCacheKeyBytes(): ByteArray {
        val existing = prefs.getString(KEY_LOCAL_CACHE_KEY, null)
        if (existing != null) {
            return Base64.getDecoder().decode(existing)
        }
        val key = ByteArray(32)
        SecureRandom().nextBytes(key)
        prefs.edit().putString(KEY_LOCAL_CACHE_KEY, Base64.getEncoder().encodeToString(key)).apply()
        return key
    }

    companion object {
        private const val KEY_HUB_URL = "tailscale_hub_url"
        private const val KEY_BEARER_TOKEN = "device_bearer_token"
        private const val KEY_SYNC_CURSOR = "delta_sync_cursor"
        private const val KEY_LOCAL_CACHE_KEY = "local_cache_key_256"
        private const val KEY_SERVER_FINGERPRINT = "pqt_server_identity_fingerprint_blake3"
        private const val DEFAULT_HUB_URL = "https://milife-hub.tailnet.ts.net:8443"

        fun isAllowedTailscaleUrl(raw: String): Boolean {
            val lower = raw.lowercase()
            return (lower.startsWith("https://") && (lower.contains(".ts.net") || lower.startsWith("https://100."))) ||
                lower.startsWith("http://127.0.0.1") ||
                lower.startsWith("http://localhost")
        }
    }
}
