package com.milife.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.milife.app.network.MiLifeApiClient
import com.milife.app.security.BiometricVaultManager
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Settings screen managing Tailscale hub connection, Android Keystore device bearer token,
 * and per-module feature toggles (preserving artifacts while hard-blocking LLM access when OFF).
 */
@Composable
fun SettingsScreen(
    vaultManager: BiometricVaultManager,
    apiClient: MiLifeApiClient,
) {
    val scope = rememberCoroutineScope()
    var hubUrl by remember { mutableStateOf(vaultManager.getHubUrl()) }
    var bearerToken by remember { mutableStateOf(vaultManager.getDeviceBearerToken() ?: "") }
    var statusMessage by remember {
        mutableStateOf("Sync cursor: #${vaultManager.getSyncCursor()}")
    }
    val modules = listOf(
        "notes",
        "diary",
        "calendar",
        "tasks_habits",
        "web_clipper",
        "voice_memos",
        "files",
        "media",
        "email_gmail",
        "backups",
    )
    var enabledMap by remember {
        mutableStateOf(
            modules.associateWith { it != "email_gmail" && it != "backups" },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Tailscale Connection & Security", style = MaterialTheme.typography.headlineSmall)

        OutlinedTextField(
            value = hubUrl,
            onValueChange = { hubUrl = it },
            label = { Text("Tailscale Hub URL (https://*.ts.net:8443)") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = bearerToken,
            onValueChange = { bearerToken = it },
            label = { Text("Device Bearer Token (stored in Android Keystore)") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                runCatching {
                    vaultManager.setHubUrl(hubUrl)
                    vaultManager.setDeviceBearerToken(bearerToken)
                    statusMessage = "Saved in Android Keystore."
                }.onFailure {
                    statusMessage = "Invalid config: ${it.message}"
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Save Connection Settings")
        }

        Text(
            text = "Pinned Server Identity (ML-DSA-65 + Ed25519): ${vaultManager.getPinnedServerFingerprint()?.take(24) ?: "Will pin on first PQT handshake"}",
            style = MaterialTheme.typography.bodySmall,
        )

        Text("Feature Modules & Hard LLM Isolation", style = MaterialTheme.typography.titleMedium)
        Text(
            "Turning a module OFF preserves encrypted artifacts on the server while blocking all LLM/MCP/RAG access.",
            style = MaterialTheme.typography.bodySmall,
        )

        modules.forEach { mod ->
            val checked = enabledMap[mod] ?: false
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(mod)
                Switch(
                    checked = checked,
                    onCheckedChange = { next ->
                        enabledMap = enabledMap + (mod to next)
                        scope.launch {
                            val body = JSONObject()
                                .put("updates", JSONObject().put(mod, next))
                                .toString()
                            apiClient.patch("/api/v1/settings/features", body)
                                .onSuccess { statusMessage = "Updated $mod = $next" }
                                .onFailure { statusMessage = "Toggle failed: ${it.message}" }
                        }
                    },
                )
            }
        }

        Text(statusMessage, style = MaterialTheme.typography.bodySmall)
    }
}
