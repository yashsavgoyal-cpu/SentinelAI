
package com.sentinelai.mobile

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

object SmsNotification {

    private const val CHANNEL_ID = "sentinel_sms_alerts"
    private const val TAG = "SentinelNotification"

    fun show(
        context: Context,
        sender: String,
        score: Int,
        riskLevel: String
    ) {

        val manager = context.getSystemService(
            Context.NOTIFICATION_SERVICE
        ) as NotificationManager

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {

            val channel = NotificationChannel(
                CHANNEL_ID,
                "SentinelAI Security Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts for suspicious SMS messages"
            }

            manager.createNotificationChannel(channel)
        }

        val notification = NotificationCompat.Builder(
            context,
            CHANNEL_ID
        )
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("SentinelAI: Suspicious SMS")
            .setContentText(
                "$riskLevel risk detected from $sender — Score: $score/100"
            )
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "A suspicious message was detected from $sender.\n" +
                                "Risk level: $riskLevel\n" +
                                "Risk score: $score/100"
                    )
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        try {

            val notificationId = System.currentTimeMillis().toInt()

            NotificationManagerCompat.from(context).notify(
                notificationId,
                notification
            )

            Log.d(TAG, "Security notification posted")

        } catch (e: SecurityException) {

            Log.e(TAG, "Notification permission not granted", e)
        }
    }
}
