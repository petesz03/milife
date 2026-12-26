package com.milife.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.milife.app.network.MiLifeApiClient
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Quick-capture screen for PQ-encrypted Notes and Android Share Sheet Web Clipper URLs.
 */
@Composable
fun NotesScreen(
    apiClient: MiLifeApiClient,
    initialSharedClipUrl: String?,
) {
    val scope = rememberCoroutineScope()
    var title by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var clipUrl by remember { mutableStateOf(initialSharedClipUrl ?: "") }
    var status by remember { mutableStateOf("Ready (all notes are PQ-encrypted server-side).") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Notes & Share Sheet Clipper", style = MaterialTheme.typography.headlineSmall)

        OutlinedTextField(
            value = title,
            onValueChange = { title = it },
            label = { Text("Note Title") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = body,
            onValueChange = { body = it },
            label = { Text("Markdown Body (supports [[backlinks]])") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                scope.launch {
                    val payload = JSONObject()
                        .put("title", title.trim())
                        .put("body_markdown", body)
                        .toString()
                    apiClient.post("/api/v1/notes", payload)
                        .onSuccess {
                            title = ""
                            body = ""
                            status = "Note saved and versioned."
                        }
                        .onFailure { status = "Save failed: ${it.message}" }
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Save Encrypted Note")
        }

        OutlinedTextField(
            value = clipUrl,
            onValueChange = { clipUrl = it },
            label = { Text("Web Clipper URL (from Android Share Sheet)") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                scope.launch {
                    val payload = JSONObject().put("url", clipUrl.trim()).toString()
                    apiClient.post("/api/v1/clips", payload)
                        .onSuccess {
                            clipUrl = ""
                            status = "Page sanitized and saved as untrusted_external clip."
                        }
                        .onFailure { status = "Clip failed: ${it.message}" }
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Clip URL Safely")
        }

        Text(status, style = MaterialTheme.typography.bodySmall)
    }
}
