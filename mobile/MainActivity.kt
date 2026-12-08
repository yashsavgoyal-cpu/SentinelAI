
package com.sentinelai.mobile


import android.Manifest
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.sentinelai.mobile.ui.theme.SentinalAITheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.text.DateFormat
import java.util.Date

private const val TAG = "SentinelMainActivity"

// Shared dashboard data used by MainActivity and SmsAnalysisWorker.
object SmsDashboardStore {

    const val KEY_STATUS = "analysis_status"
    const val KEY_SCORE = "analysis_score"
    const val KEY_LEVEL = "analysis_level"
    const val KEY_RECOMMENDATION = "analysis_recommendation"

    const val RECEIVED = "Received"
    const val PROCESSING = "Processing"
    const val COMPLETED = "Completed"
    const val FAILED = "Failed"

    fun setProcessing(context: android.content.Context) {
        context.getSharedPreferences(
            SmsReceiver.PREFS_NAME,
            android.content.Context.MODE_PRIVATE
        ).edit()
            .putString(KEY_STATUS, PROCESSING)
            .remove(KEY_SCORE)
            .remove(KEY_LEVEL)
            .remove(KEY_RECOMMENDATION)
            .apply()
    }

    fun setCompleted(
        context: android.content.Context,
        score: Int,
        level: String,
        recommendation: String
    ) {
        context.getSharedPreferences(
            SmsReceiver.PREFS_NAME,
            android.content.Context.MODE_PRIVATE
        ).edit()
            .putString(KEY_STATUS, COMPLETED)
            .putInt(KEY_SCORE, score)
            .putString(KEY_LEVEL, level)
            .putString(KEY_RECOMMENDATION, recommendation)
            .apply()
    }

    fun setFailed(context: android.content.Context) {
        context.getSharedPreferences(
            SmsReceiver.PREFS_NAME,
            android.content.Context.MODE_PRIVATE
        ).edit()
            .putString(KEY_STATUS, FAILED)
            .apply()
    }
}

class MainActivity : ComponentActivity() {

    private val permissionLauncher =
        registerForActivityResult(
            ActivityResultContracts.RequestMultiplePermissions()
        ) { permissions ->
            permissions.forEach { (permission, granted) ->
                Log.d(TAG, "$permission granted: $granted")
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val permissions = mutableListOf(
            Manifest.permission.RECEIVE_SMS
        )

        if (Build.VERSION.SDK_INT >= 33) {
            permissions.add(Manifest.permission.POST_NOTIFICATIONS)
        }

        val missingPermissions = permissions.filter {
            ContextCompat.checkSelfPermission(
                this,
                it
            ) != PackageManager.PERMISSION_GRANTED
        }

        if (missingPermissions.isNotEmpty()) {
            permissionLauncher.launch(
                missingPermissions.toTypedArray()
            )
        }

        enableEdgeToEdge()

        setContent {
            SentinalAITheme {
                SentinelScreen()
            }
        }
    }
}

@Composable
fun SmsReceptionCard() {

    val context = LocalContext.current

    val preferences = remember(context) {
        context.getSharedPreferences(
            SmsReceiver.PREFS_NAME,
            android.content.Context.MODE_PRIVATE
        )
    }

    var lastSender by remember(preferences) {
        mutableStateOf(
            preferences.getString(
                SmsReceiver.KEY_LAST_SENDER,
                null
            )
        )
    }

    var lastReceivedAt by remember(preferences) {
        mutableLongStateOf(
            preferences.getLong(
                SmsReceiver.KEY_LAST_RECEIVED,
                0L
            )
        )
    }

    var status by remember(preferences) {
        mutableStateOf(
            preferences.getString(
                SmsDashboardStore.KEY_STATUS,
                SmsDashboardStore.RECEIVED
            ) ?: SmsDashboardStore.RECEIVED
        )
    }

    var score by remember(preferences) {
        mutableIntStateOf(
            preferences.getInt(
                SmsDashboardStore.KEY_SCORE,
                -1
            )
        )
    }

    var riskLevel by remember(preferences) {
        mutableStateOf(
            preferences.getString(
                SmsDashboardStore.KEY_LEVEL,
                ""
            ) ?: ""
        )
    }

    var recommendation by remember(preferences) {
        mutableStateOf(
            preferences.getString(
                SmsDashboardStore.KEY_RECOMMENDATION,
                ""
            ) ?: ""
        )
    }

    DisposableEffect(preferences) {

        val listener =
            SharedPreferences.OnSharedPreferenceChangeListener { prefs, key ->

                if (
                    key == SmsReceiver.KEY_LAST_SENDER ||
                    key == SmsReceiver.KEY_LAST_RECEIVED
                ) {
                    lastSender = prefs.getString(
                        SmsReceiver.KEY_LAST_SENDER,
                        null
                    )

                    lastReceivedAt = prefs.getLong(
                        SmsReceiver.KEY_LAST_RECEIVED,
                        0L
                    )
                }

                if (
                    key == SmsDashboardStore.KEY_STATUS ||
                    key == SmsDashboardStore.KEY_SCORE ||
                    key == SmsDashboardStore.KEY_LEVEL ||
                    key == SmsDashboardStore.KEY_RECOMMENDATION
                ) {
                    status = prefs.getString(
                        SmsDashboardStore.KEY_STATUS,
                        SmsDashboardStore.RECEIVED
                    ) ?: SmsDashboardStore.RECEIVED

                    score = prefs.getInt(
                        SmsDashboardStore.KEY_SCORE,
                        -1
                    )

                    riskLevel = prefs.getString(
                        SmsDashboardStore.KEY_LEVEL,
                        ""
                    ) ?: ""

                    recommendation = prefs.getString(
                        SmsDashboardStore.KEY_RECOMMENDATION,
                        ""
                    ) ?: ""
                }
            }

        preferences.registerOnSharedPreferenceChangeListener(listener)

        onDispose {
            preferences.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }

    val statusColor = when (status) {
        SmsDashboardStore.RECEIVED -> Color(0xFF1976D2)
        SmsDashboardStore.PROCESSING -> Color(0xFFE0A000)
        SmsDashboardStore.COMPLETED -> Color(0xFF2E8B57)
        SmsDashboardStore.FAILED -> Color(0xFFD32F2F)
        else -> MaterialTheme.colorScheme.primary
    }

    val riskColor = when (riskLevel.lowercase()) {
        "critical" -> Color(0xFFD32F2F)
        "high" -> Color(0xFFE66B22)
        "medium" -> Color(0xFFE0A000)
        "low" -> Color(0xFF2E8B57)
        else -> MaterialTheme.colorScheme.primary
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {

        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                Text(
                    text = "SMS Protection Dashboard",
                    style = MaterialTheme.typography.titleMedium
                )

                Spacer(modifier = Modifier.weight(1f))

                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = "ACTIVE",
                        modifier = Modifier.padding(
                            horizontal = 10.dp,
                            vertical = 5.dp
                        ),
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }

            HorizontalDivider()

            if (lastReceivedAt > 0L && !lastSender.isNullOrBlank()) {

                Text(
                    text = "Latest SMS received",
                    color = Color(0xFF2E8B57),
                    style = MaterialTheme.typography.titleSmall
                )

                Text("Sender: $lastSender")

                Text(
                    text = DateFormat.getDateTimeInstance().format(
                        Date(lastReceivedAt)
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )

                HorizontalDivider()

                Text(
                    text = "Analysis Status",
                    style = MaterialTheme.typography.titleMedium
                )

                Surface(
                    color = statusColor.copy(alpha = 0.12f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = status.uppercase(),
                        color = statusColor,
                        modifier = Modifier.padding(
                            horizontal = 12.dp,
                            vertical = 7.dp
                        ),
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                when (status) {

                    SmsDashboardStore.RECEIVED -> {
                        Text("SMS captured. Waiting for analysis.")
                    }

                    SmsDashboardStore.PROCESSING -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp
                            )

                            Text("SentinelAI is analysing this SMS...")
                        }
                    }

                    SmsDashboardStore.COMPLETED -> {

                        if (score >= 0) {

                            HorizontalDivider()

                            Text(
                                text = "RISK SCORE",
                                style = MaterialTheme.typography.labelLarge
                            )

                            Text(
                                text = "$score / 100",
                                style = MaterialTheme.typography.displayMedium,
                                color = riskColor
                            )

                            Text(
                                text = riskLevel.uppercase(),
                                color = riskColor,
                                style = MaterialTheme.typography.titleMedium
                            )
                        }

                        if (recommendation.isNotBlank()) {

                            HorizontalDivider()

                            Text(
                                text = "Security Recommendation",
                                style = MaterialTheme.typography.titleSmall
                            )

                            Text(recommendation)
                        }
                    }

                    SmsDashboardStore.FAILED -> {
                        Text(
                            text = "Analysis could not be completed. " +
                                    "Please check the backend connection.",
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }

            } else {

                Text(
                    text = "Waiting for incoming SMS",
                    style = MaterialTheme.typography.titleSmall
                )

                Text(
                    text = "SentinelAI has not recorded an incoming SMS yet.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
fun SentinelScreen() {

    var message by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {

        Text(
            text = "SENTINEL AI",
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.primary
        )

        Text(
            text = "AI-Powered Threat Detection",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        SmsReceptionCard()

        HorizontalDivider()

        Text(
            text = "Message Analysis",
            style = MaterialTheme.typography.titleLarge
        )

        OutlinedTextField(
            value = message,
            onValueChange = {
                message = it
                error = null
            },
            modifier = Modifier.fillMaxWidth(),
            label = {
                Text("Enter a message to analyse")
            },
            placeholder = {
                Text("Paste a suspicious SMS or message here...")
            },
            minLines = 5,
            maxLines = 8
        )

        Button(
            onClick = {

                if (message.isBlank()) {
                    error = "Please enter a message first."
                    return@Button
                }

                if (
                    SentinelConfig.API_TOKEN.isBlank() ||
                    SentinelConfig.API_TOKEN == "YOUR_LOCAL_API_TOKEN"
                ) {
                    error = "API token is missing. Configure SentinelConfig.kt."
                    return@Button
                }

                val messageToAnalyze = message.trim()

                loading = true
                result = null
                error = null

                scope.launch {

                    try {

                        val json = withContext(Dispatchers.IO) {

                            var connection: HttpURLConnection? = null

                            try {

                                connection =
                                    URL(SentinelConfig.API_URL)
                                        .openConnection() as HttpURLConnection

                                connection.requestMethod = "POST"
                                connection.connectTimeout = 15000
                                connection.readTimeout = 240000
                                connection.doOutput = true

                                connection.setRequestProperty(
                                    "Content-Type",
                                    "application/json; charset=utf-8"
                                )

                                connection.setRequestProperty(
                                    "Authorization",
                                    "Bearer ${SentinelConfig.API_TOKEN}"
                                )

                                val request = JSONObject().apply {
                                    put("message", messageToAnalyze)
                                }

                                connection.outputStream.use { output ->
                                    output.write(
                                        request.toString()
                                            .toByteArray(Charsets.UTF_8)
                                    )
                                }

                                val status = connection.responseCode

                                val responseStream =
                                    if (status in 200..299) {
                                        connection.inputStream
                                    } else {
                                        connection.errorStream
                                    }

                                val responseText = responseStream
                                    ?.bufferedReader()
                                    ?.use { it.readText() }
                                    ?: ""

                                if (status !in 200..299) {
                                    throw Exception(
                                        "Server returned HTTP $status: $responseText"
                                    )
                                }

                                JSONObject(responseText)

                            } finally {
                                connection?.disconnect()
                            }
                        }

                        result = json

                    } catch (e: Exception) {

                        Log.e(TAG, "Message analysis failed", e)

                        error = e.message
                            ?: "Unknown connection error."

                    } finally {
                        loading = false
                    }
                }
            },
            modifier = Modifier.fillMaxWidth(),
            enabled = !loading
        ) {
            Text(
                if (loading) "Analysing..." else "Analyse Message"
            )
        }

        if (loading) {

            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {

                CircularProgressIndicator()

                Spacer(modifier = Modifier.height(8.dp))

                Text("SentinelAI is analysing your message...")

                Text(
                    "AI analysis may take a few minutes.",
                    fontSize = 12.sp
                )
            }
        }

        error?.let {

            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer
                )
            ) {
                Text(
                    text = it,
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
        }

        result?.let { json ->
            AnalysisResults(json)
        }

        Spacer(modifier = Modifier.height(20.dp))
    }
}

@Composable
fun AnalysisResults(json: JSONObject) {

    val score = json.optInt("risk_score", 0)
    val level = json.optString("risk_level", "Unknown")
    val valid = json.optBoolean("valid", false)

    val riskColor = when (level.lowercase()) {
        "critical" -> Color(0xFFD32F2F)
        "high" -> Color(0xFFE66B22)
        "medium" -> Color(0xFFE0A000)
        "low" -> Color(0xFF2E8B57)
        else -> MaterialTheme.colorScheme.primary
    }

    val messageAnalysis = json.optJSONObject("message_analysis")
    val findings = messageAnalysis?.optJSONObject("findings")

    val urlAnalysis = json.optJSONObject("url_analysis")
    val aiAnalysis = json.optJSONObject("ai_analysis")

    val aiDetails =
        aiAnalysis?.optJSONObject("details") ?: aiAnalysis

    HorizontalDivider()

    Text(
        text = "Analysis Results",
        style = MaterialTheme.typography.titleLarge
    )

    if (!valid) {
        Text("The server returned an invalid analysis.")
        return
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {

        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {

            Text(
                "RISK SCORE",
                style = MaterialTheme.typography.labelLarge
            )

            Text(
                "$score / 100",
                style = MaterialTheme.typography.displayMedium,
                color = riskColor
            )

            Text(
                level.uppercase(),
                color = riskColor,
                style = MaterialTheme.typography.titleMedium
            )
        }
    }

    Text(
        "Detection Findings",
        style = MaterialTheme.typography.titleMedium
    )

    if (findings != null) {

        val categories = listOf(
            "urgency",
            "threats",
            "credential_requests",
            "financial_lures"
        )

        categories.forEach { category ->

            val items = findings.optJSONArray(category)

            if (items != null && items.length() > 0) {

                Text(
                    category.replace("_", " ").uppercase(),
                    style = MaterialTheme.typography.labelLarge
                )

                for (i in 0 until items.length()) {
                    Text("• ${items.optString(i)}")
                }
            }
        }

    } else {
        Text("No rule-based findings were provided.")
    }

    Text(
        "URL Analysis",
        style = MaterialTheme.typography.titleMedium
    )

    Text(
        "URLs detected: ${urlAnalysis?.optInt("urls_found", 0) ?: 0}"
    )

    val urlResults = urlAnalysis?.optJSONArray("results")

    if (urlResults != null) {

        for (i in 0 until urlResults.length()) {

            val item = urlResults.optJSONObject(i) ?: continue

            Text("URL: ${item.optString("url")}")
            Text("URL risk score: ${item.optInt("risk_score")}/100")

            val reasons = item.optJSONArray("reasons")

            if (reasons != null) {
                for (j in 0 until reasons.length()) {
                    Text("• ${reasons.optString(j)}")
                }
            }
        }
    }

    Text(
        "AI Analysis",
        style = MaterialTheme.typography.titleMedium
    )

    val aiStatus = aiAnalysis?.optString(
        "status",
        if (aiAnalysis.optBoolean("available", false)) {
            "Available"
        } else {
            "Unavailable"
        }
    ) ?: "Unavailable"

    Text("Status: $aiStatus")

    if (aiDetails != null) {

        Text(
            "AI confidence: ${
                (aiDetails.optDouble("confidence", 0.0) * 100).toInt()
            }%"
        )

        val scamTypes = aiDetails.optJSONArray("scam_types")

        val scamTypesText = scamTypes?.let { array ->
            (0 until array.length()).joinToString {
                array.optString(it)
            }
        } ?: "None"

        Text("Scam types: $scamTypesText")

        val explanations = aiDetails.optJSONArray("explanation")

        if (explanations != null) {
            for (i in 0 until explanations.length()) {
                Text("• ${explanations.optString(i)}")
            }
        }

        Text(
            text = "AI Recommendation",
            style = MaterialTheme.typography.titleSmall
        )

        Text(
            aiDetails.optString(
                "recommended_action",
                "No recommendation available."
            )
        )

    } else {
        Text("AI analysis details were not included in the response.")
    }

    Text(
        text = "Final Recommendation",
        style = MaterialTheme.typography.titleMedium
    )

    Text(
        json.optString(
            "recommended_action",
            "No recommendation available."
        )
    )

    Text(
        text = "Engine version: ${json.optString("engine_version", "Unknown")}",
        style = MaterialTheme.typography.labelSmall
    )
}
