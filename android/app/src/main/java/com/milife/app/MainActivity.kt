package com.milife.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import com.milife.app.security.BiometricVaultManager
import com.milife.app.sync.SyncWorker
import com.milife.app.ui.MiLifeApp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val sharedClipUrl = if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            intent.getStringExtra(Intent.EXTRA_TEXT)
        } else {
            null
        }

        val vaultManager = BiometricVaultManager(applicationContext)
        SyncWorker.schedulePeriodicDeltaSync(applicationContext)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(color = MaterialTheme.colorScheme.background) {
                    MiLifeApp(
                        vaultManager = vaultManager,
                        initialSharedClipUrl = sharedClipUrl,
                    )
                }
            }
        }
    }
}
