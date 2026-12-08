
package com.sentinelai.mobile

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.util.Log

object CallScreeningStore {

    const val PREFS_NAME = "sentinel_call_status"

    const val KEY_LAST_CALLER = "last_caller"
    const val KEY_LAST_CALL_TIME = "last_call_time"

}

class SentinelCallScreeningService : CallScreeningService() {

    companion object {
        private const val TAG = "SentinelCallScreening"
    }

    override fun onScreenCall(callDetails: Call.Details) {

        // Ignore outgoing calls on Android 10 and above.
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            callDetails.callDirection != Call.Details.DIRECTION_INCOMING
        ) {
            return
        }

        // Always allow the incoming call in this milestone.
        // Respond immediately; Android requires a response within 5 seconds.
        val response = CallResponse.Builder()
            .setDisallowCall(false)
            .setRejectCall(false)
            .setSkipCallLog(false)
            .setSkipNotification(false)
            .build()

        respondToCall(callDetails, response)

        // Extract the caller number.
        val callerNumber =
            callDetails.handle
                ?.schemeSpecificPart
                ?.takeIf { it.isNotBlank() }
                ?: "Private / unavailable"

        // Save the latest incoming call information.
        getSharedPreferences(
            CallScreeningStore.PREFS_NAME,
            MODE_PRIVATE
        ).edit()
            .putString(
                CallScreeningStore.KEY_LAST_CALLER,
                callerNumber
            )
            .putLong(
                CallScreeningStore.KEY_LAST_CALL_TIME,
                System.currentTimeMillis()
            )
            .apply()

        Log.i(TAG, "Incoming call detected: $callerNumber")
    }
}
