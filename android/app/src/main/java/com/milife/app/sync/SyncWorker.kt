package com.milife.app.sync

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters

/**
 * Periodic WorkManager task for incremental delta sync and background photo/video uploads
 * when connected to the user's Tailscale network.
 */
class SyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        // Phase 1+: Invoke HubBridge delta sync via milife-client-core and flush offline outbox.
        return Result.success()
    }
}
