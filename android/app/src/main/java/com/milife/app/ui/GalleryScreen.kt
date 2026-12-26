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

/**
 * Photos & Videos gallery screen supporting multi-tier preview quality (`thumb` vs `medium` vs
 * `original` HTTP Range streaming) and storage quota visibility.
 */
@Composable
fun GalleryScreen(apiClient: MiLifeApiClient) {
    val scope = rememberCoroutineScope()
    var previewTier by remember { mutableStateOf("thumb") }
    var storageSummary by remember { mutableStateOf("Tap Refresh to query SSD & preview cache stats.") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Photos & Videos (Multi-Tier Cache)", style = MaterialTheme.typography.headlineSmall)

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("thumb", "medium", "original").forEach { tier ->
                OutlinedButton(onClick = { previewTier = tier }) {
                    Text(if (previewTier == tier) "[$tier]" else tier)
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Active Preview Tier: $previewTier", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Background sync checks GET /api/v1/media/exists/{blake3} before uploading so unchanged photos are never re-transferred.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(storageSummary, style = MaterialTheme.typography.bodySmall)
            }
        }

        Button(
            onClick = {
                scope.launch {
                    apiClient.get("/api/v1/storage/stats")
                        .onSuccess { storageSummary = it }
                        .onFailure { storageSummary = "Failed: ${it.message}" }
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Refresh Storage & Cache Quota")
        }
    }
}
