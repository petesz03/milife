package com.milife.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.milife.app.network.MiLifeApiClient
import com.milife.app.security.BiometricVaultManager

enum class MiLifeDestination(val label: String) {
    Chat("Chat"),
    Notes("Notes"),
    Gallery("Gallery"),
    Settings("Settings"),
}

@Composable
fun MiLifeApp(
    vaultManager: BiometricVaultManager,
    initialSharedClipUrl: String?,
) {
    val apiClient = remember(vaultManager) { MiLifeApiClient(vaultManager) }
    var destination by remember {
        mutableStateOf(
            if (initialSharedClipUrl != null) MiLifeDestination.Notes else MiLifeDestination.Chat,
        )
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                MiLifeDestination.entries.forEach { dest ->
                    NavigationBarItem(
                        selected = destination == dest,
                        onClick = { destination = dest },
                        icon = { Text(dest.label.take(1)) },
                        label = { Text(dest.label) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (destination) {
                MiLifeDestination.Chat -> ChatScreen(apiClient = apiClient)
                MiLifeDestination.Notes -> NotesScreen(
                    apiClient = apiClient,
                    initialSharedClipUrl = initialSharedClipUrl,
                )
                MiLifeDestination.Gallery -> GalleryScreen(apiClient = apiClient)
                MiLifeDestination.Settings -> SettingsScreen(
                    vaultManager = vaultManager,
                    apiClient = apiClient,
                )
            }
        }
    }
}
