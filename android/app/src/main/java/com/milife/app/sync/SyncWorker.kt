package com.milife.app.sync

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.milife.app.network.MiLifeApiClient
import com.milife.app.security.BiometricVaultManager
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Background [CoroutineWorker] that pulls incremental delta-sync changes from
 * `GET /api/v1/sync/changes?since=<cursor>` without refetching unchanged records.
 *
 * When paired with the `milife-client-core` JNI library (`cargo-ndk`), fetched changes are
 * sealed with the Android Keystore-backed 256-bit XChaCha20-Poly1305 cache key and photo uploads
 * check `GET /api/v1/media/exists/{blake3}` first to eliminate duplicate transfers over Tailscale.
 */
class SyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val vault = BiometricVaultManager(applicationContext)
        if (vault.getDeviceBearerToken().isNullOrBlank()) {
            return Result.success()
        }

        val api = MiLifeApiClient(vault)
        val cursor = vault.getSyncCursor()
        val resp = api.get("/api/v1/sync/changes?since=$cursor&limit=200")
        return resp.fold(
            onSuccess = { body ->
                val json = JSONObject(body)
                val nextCursor = json.optLong("next_cursor", cursor)
                if (nextCursor > cursor) {
                    vault.setSyncCursor(nextCursor)
                }
                Result.success()
            },
            onFailure = {
                Result.retry()
            },
        )
    }

    companion object {
        private const val UNIQUE_WORK_NAME = "milife_delta_sync"

        fun schedulePeriodicDeltaSync(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            val request = PeriodicWorkRequestBuilder<SyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request,
            )
        }
    }
}
