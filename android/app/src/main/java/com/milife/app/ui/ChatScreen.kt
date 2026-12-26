package com.milife.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Unified LLM Chat screen with per-session permission slider (`read_only`, `stage_drafts`,
 * `reversible_writes`), explicit `require_confirmation_for_all_tools` toggle, taint indicator,
 * and single-use BLAKE3-bound confirmation approval cards.
 */
@Composable
fun ChatScreen(apiClient: MiLifeApiClient) {
    val scope = rememberCoroutineScope()
    var permissionLevel by remember { mutableStateOf("read_only") }
    var confirmAllTools by remember { mutableStateOf(false) }
    var tainted by remember { mutableStateOf(false) }
    var promptText by remember { mutableStateOf("") }
    var sessionId by remember { mutableStateOf<String?>(null) }
    var lastReply by remember { mutableStateOf("Start a unified LLM session over Tailscale.") }
    var pendingTokenId by remember { mutableStateOf<String?>(null) }
    var pendingToolSummary by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Unified LLM Chat", style = MaterialTheme.typography.headlineSmall)

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Confirm every LLM tool call")
                    Switch(
                        checked = confirmAllTools,
                        onCheckedChange = { confirmAllTools = it },
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("read_only", "stage_drafts", "reversible_writes").forEach { level ->
                        OutlinedButton(onClick = { permissionLevel = level }) {
                            Text(if (permissionLevel == level) "[$level]" else level)
                        }
                    }
                }

                Text(
                    text = if (tainted) "Session status: TAINTED (untrusted external content)" else "Session status: Clean",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        pendingTokenId?.let { tokenId ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Confirmation Required", style = MaterialTheme.typography.titleMedium)
                    Text(pendingToolSummary ?: "Approve pending tool call?")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = {
                            scope.launch {
                                apiClient.post("/api/v1/chat/confirmations/$tokenId/approve", "{}")
                                    .onSuccess {
                                        lastReply = "Approved and executed: $it"
                                        pendingTokenId = null
                                        pendingToolSummary = null
                                    }
                                    .onFailure { lastReply = "Approval failed: ${it.message}" }
                            }
                        }) { Text("Approve") }
                        OutlinedButton(onClick = {
                            scope.launch {
                                apiClient.post("/api/v1/chat/confirmations/$tokenId/reject", "{}")
                                pendingTokenId = null
                                pendingToolSummary = null
                                lastReply = "Tool call rejected."
                            }
                        }) { Text("Reject") }
                    }
                }
            }
        }

        Text(lastReply, style = MaterialTheme.typography.bodyMedium)

        OutlinedTextField(
            value = promptText,
            onValueChange = { promptText = it },
            label = { Text("Ask MiLife Hub…") },
            modifier = Modifier.fillMaxWidth(),
        )

        Button(
            onClick = {
                val content = promptText.trim()
                if (content.isEmpty()) return@Button
                scope.launch {
                    val activeId = sessionId ?: run {
                        val createBody = JSONObject()
                            .put("title", "Android Session")
                            .put("permission_level", permissionLevel)
                            .put("require_confirmation_for_all_tools", confirmAllTools)
                            .toString()
                        val created = apiClient.post("/api/v1/chat/sessions", createBody)
                        created.getOrNull()?.let { JSONObject(it).optString("session_id") }
                    }
                    if (activeId.isNullOrBlank()) {
                        lastReply = "Configure your Tailscale hub URL and device token in Settings first."
                        return@launch
                    }
                    sessionId = activeId
                    val msgBody = JSONObject()
                        .put("content", content)
                        .put("use_rag", true)
                        .toString()
                    apiClient.post("/api/v1/chat/sessions/$activeId/messages", msgBody)
                        .onSuccess { resp ->
                            val json = JSONObject(resp)
                            tainted = json.optJSONObject("session")?.optBoolean("tainted", false) ?: false
                            lastReply = json.optJSONObject("assistant_message")?.optString("content") ?: resp
                            val conf = json.optJSONObject("confirmation_required")
                            if (conf != null) {
                                pendingTokenId = conf.optString("token_id")
                                pendingToolSummary = "${conf.optString("tool_name")}: ${conf.optString("reason")}"
                            }
                            promptText = ""
                        }
                        .onFailure { lastReply = "Error: ${it.message}" }
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Send")
        }
    }
}
