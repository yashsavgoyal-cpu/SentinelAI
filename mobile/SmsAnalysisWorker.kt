
package com.sentinelai.mobile

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL

class SmsAnalysisWorker(
    context: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(context, workerParams) {

    companion object {
        private const val TAG = "SmsAnalysisWorker"
    }

    override suspend fun doWork(): Result {

        val sender = inputData.getString("sender") ?: "Unknown"
        val message = inputData.getString("message")

        if (message.isNullOrBlank()) {
            SmsDashboardStore.setFailed(applicationContext)
            return Result.failure()
        }

        var connection: HttpURLConnection? = null

        return try {

            Log.d(TAG, "Starting analysis for SMS from $sender")

            // Update dashboard immediately.
            SmsDashboardStore.setProcessing(applicationContext)

            if (SentinelConfig.API_TOKEN.isBlank()) {
                Log.e(TAG, "API token is missing")
                SmsDashboardStore.setFailed(applicationContext)
                return Result.failure()
            }

            connection = URL(SentinelConfig.API_URL)
                .openConnection() as HttpURLConnection

            connection.requestMethod = "POST"
            connection.connectTimeout = 15000
            connection.readTimeout = 240000
            connection.doOutput = true

            connection.setRequestProperty(
                "Content-Type",
                "application/json"
            )

            connection.setRequestProperty(
                "Authorization",
                "Bearer ${SentinelConfig.API_TOKEN}"
            )

            val requestBody = JSONObject()
                .put("message", message)
                .toString()

            connection.outputStream.use { output ->
                output.write(
                    requestBody.toByteArray(Charsets.UTF_8)
                )
            }

            val responseCode = connection.responseCode

            Log.d(TAG, "Backend response code: $responseCode")

            if (responseCode !in 200..299) {

                Log.e(
                    TAG,
                    "Backend request failed: HTTP $responseCode"
                )

                if (responseCode in 400..499) {
                    SmsDashboardStore.setFailed(applicationContext)
                    return Result.failure()
                }

                // Keep the dashboard in Processing while WorkManager retries.
                return Result.retry()
            }

            val response = connection.inputStream
                .bufferedReader()
                .use { it.readText() }

            val result = JSONObject(response)

            if (!result.optBoolean("valid", false)) {
                Log.e(TAG, "Backend returned an invalid analysis")
                SmsDashboardStore.setFailed(applicationContext)
                return Result.failure()
            }

            val score = result.optInt("risk_score", 0)
            val riskLevel = result.optString("risk_level", "unknown")

            // Obtain the final recommendation from the backend response.
            var recommendation = result.optString(
                "recommended_action",
                ""
            )

            if (recommendation.isBlank()) {

                val aiAnalysis = result.optJSONObject("ai_analysis")
                val aiDetails = aiAnalysis?.optJSONObject("details")
                    ?: aiAnalysis

                recommendation = aiDetails?.optString(
                    "recommended_action",
                    ""
                ) ?: ""
            }

            if (recommendation.isBlank()) {
                recommendation = "No recommendation available."
            }

            // Save completed analysis to the dashboard.
            SmsDashboardStore.setCompleted(
                applicationContext,
                score,
                riskLevel,
                recommendation
            )

            Log.d(
                TAG,
                "Analysis completed. Score=$score, Risk=$riskLevel"
            )

            if (score >= 20) {

                SmsNotification.show(
                    applicationContext,
                    sender,
                    score,
                    riskLevel
                )

                Log.d(TAG, "Security notification displayed")

            } else {

                Log.d(TAG, "No notification required for this score")
            }

            Result.success()

        } catch (e: SocketTimeoutException) {

            Log.e(TAG, "Backend request timed out", e)
            Result.retry()

        } catch (e: IOException) {

            Log.e(TAG, "Network communication failed", e)
            Result.retry()

        } catch (e: Exception) {

            Log.e(TAG, "SMS analysis failed", e)
            SmsDashboardStore.setFailed(applicationContext)
            Result.failure()

        } finally {
            connection?.disconnect()
        }
    }
}
