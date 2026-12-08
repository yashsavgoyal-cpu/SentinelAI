
package com.sentinelai.mobile

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.util.Log
import android.widget.Toast
import androidx.work.Data
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager

class SmsReceiver : BroadcastReceiver() {

    companion object {
        private const val TAG = "SentinelSMS"
        const val PREFS_NAME = "sentinel_sms_status"
        const val KEY_LAST_SENDER = "last_sender"
        const val KEY_LAST_RECEIVED = "last_received_at"
    }

    override fun onReceive(context: Context, intent: Intent) {

        Log.d(TAG, "SMS receiver triggered!")

        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) {
            Log.w(TAG, "Unexpected broadcast action")
            return
        }

        val pendingResult = goAsync()

        try {
            val messages =
                Telephony.Sms.Intents.getMessagesFromIntent(intent)

            if (messages.isNullOrEmpty()) {
                Log.w(TAG, "No SMS messages found")
                return
            }

            val sender =
                messages.firstOrNull()?.originatingAddress ?: "Unknown"

            val messageBody = messages.joinToString(separator = "") {
                it.messageBody ?: ""
            }

            if (messageBody.isBlank()) {
                Log.w(TAG, "SMS body is empty")
                return
            }

            Log.d(TAG, "SMS received from: $sender")

            // Save reception status for the SentinelAI interface.
            val preferences = context.getSharedPreferences(
                PREFS_NAME,
                Context.MODE_PRIVATE
            )

            preferences.edit()
                .putString(KEY_LAST_SENDER, sender)
                .putLong(KEY_LAST_RECEIVED, System.currentTimeMillis())
                .apply()

            // Show reception confirmation.
            Toast.makeText(
                context.applicationContext,
                "SentinelAI: SMS received!",
                Toast.LENGTH_LONG
            ).show()

            // Existing backend analysis workflow remains unchanged.
            val inputData = Data.Builder()
                .putString("sender", sender)
                .putString("message", messageBody)
                .build()

            val workRequest =
                OneTimeWorkRequestBuilder<SmsAnalysisWorker>()
                    .setInputData(inputData)
                    .build()

            WorkManager.getInstance(context).enqueue(workRequest)

            Log.d(TAG, "SMS analysis work enqueued")

        } catch (e: Exception) {
            Log.e(TAG, "Failed to process SMS broadcast", e)

        } finally {
            pendingResult.finish()
        }
    }
}
