package io.veritas.sentinel

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/**
 * Handles native system notifications for security audits and prompt injection tripwires.
 * Implements Android 8.0+ channels and Android 13+ runtime permissions (Step 14).
 */
class NotificationHelper(private val context: Context) {

    companion object {
        const val CHANNEL_ALERTS_ID = "veritas_alerts_channel"
        const val CHANNEL_SCANS_ID = "veritas_scans_channel"
        private const val NOTIFICATION_ID_BASE = 4000
    }

    private var notificationCounter = 0

    init {
        createNotificationChannels()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            // Critical alerts channel (High importance with vibration & sound)
            val alertsChannel = NotificationChannel(
                CHANNEL_ALERTS_ID,
                context.getString(R.string.notification_channel_alerts_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = context.getString(R.string.notification_channel_alerts_desc)
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 250, 150, 250)
            }

            // Normal scan completions channel (Default importance)
            val scansChannel = NotificationChannel(
                CHANNEL_SCANS_ID,
                context.getString(R.string.notification_channel_scans_name),
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = context.getString(R.string.notification_channel_scans_desc)
            }

            manager.createNotificationChannel(alertsChannel)
            manager.createNotificationChannel(scansChannel)
        }
    }

    fun sendSecurityNotification(title: String, message: String, isCritical: Boolean = false) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ActivityCompat.checkSelfPermission(
                    context,
                    android.Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                // Permission not granted, skip
                return
            }
        }

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val channelId = if (isCritical) CHANNEL_ALERTS_ID else CHANNEL_SCANS_ID
        val priority = if (isCritical) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT

        val builder = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_stat_veritas)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(priority)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)

        if (isCritical) {
            builder.setVibrate(longArrayOf(0, 300, 150, 300))
        }

        try {
            val notificationId = NOTIFICATION_ID_BASE + (notificationCounter++ % 100)
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
        } catch (ignored: SecurityException) {
        }
    }
}
