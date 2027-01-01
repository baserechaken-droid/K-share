package com.kshare.app.transfer

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.kshare.app.data.KShareDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Foreground data-sync service keeping active/large (1 GB+) transfers reliable in the background
 * with low-overhead progress notifications. Stops automatically when transfers finish.
 */
class TransferForegroundService : Service() {
    override fun onCreate() {
        super.onCreate()
        ensureChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val title = intent?.getStringExtra(EXTRA_TITLE) ?: "K-SHARE transfer in progress"
                val detail = intent?.getStringExtra(EXTRA_DETAIL) ?: "Encrypted local transfer"
                val progress = intent?.getIntExtra(EXTRA_PROGRESS, -1) ?: -1
                val notification = buildNotification(this, title, detail, progress)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                        } else {
                            0
                        }
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val CHANNEL_ID = "kshare_transfer_channel"
        const val NOTIFICATION_ID = 4123
        const val ACTION_UPDATE = "com.kshare.app.ACTION_TRANSFER_UPDATE"
        const val ACTION_STOP = "com.kshare.app.ACTION_TRANSFER_STOP"
        const val EXTRA_TITLE = "title"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_PROGRESS = "progress"

        fun ensureChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "K-SHARE File Transfers",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Shows progress for active K-SHARE transfers and recovery alerts"
                }
                nm.createNotificationChannel(ch)
            }
        }

        fun buildNotification(context: Context, title: String, detail: String, progress: Int): Notification {
            ensureChannel(context)
            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle(title)
                .setContentText(detail)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .apply {
                    if (progress in 0..100) {
                        setProgress(100, progress, false)
                    } else {
                        setProgress(0, 0, true)
                    }
                }
                .build()
        }

        @Volatile
        private var isRunning: Boolean = false

        fun startOrUpdate(context: Context, title: String, detail: String, progress: Int) {
            isRunning = true
            val intent = Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_UPDATE
                putExtra(EXTRA_TITLE, title)
                putExtra(EXTRA_DETAIL, detail)
                putExtra(EXTRA_PROGRESS, progress)
            }
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }.onFailure { isRunning = false }
        }

        fun stop(context: Context) {
            if (!isRunning) return
            isRunning = false
            runCatching {
                context.stopService(Intent(context, TransferForegroundService::class.java))
            }
        }

        fun notifyInterruptedAfterBoot(context: Context, count: Int) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            ensureChannel(context)
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val n = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("K-SHARE: $count interrupted transfer(s)")
                .setContentText("Open K-SHARE to resume verified chunks or retry saving.")
                .setAutoCancel(true)
                .build()
            nm.notify(NOTIFICATION_ID + 1, n)
        }
    }
}

/**
 * Lightweight BOOT_COMPLETED receiver that checks Room for interrupted transfers without starting
 * camera, BLE scanning, or background sockets. Posts a passive notification when resumable items exist.
 */
class BootRecoveryReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val dao = KShareDatabase.getInstance(context).transferRecoveryDao()
                val incomplete = dao.getIncompleteManifests()
                if (incomplete.isNotEmpty()) {
                    TransferForegroundService.notifyInterruptedAfterBoot(context, incomplete.size)
                }
            } finally {
                pending.finish()
            }
        }
    }
}
