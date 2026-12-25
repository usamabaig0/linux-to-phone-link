package org.bridgelink.mobile.android.services

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Path
import android.view.accessibility.AccessibilityEvent
import androidx.core.content.ContextCompat

/**
 * Isolated `:accsvc` process AccessibilityService for optional remote input (back, home, recents, tap).
 * Disabled by default until the user explicitly enables it in Android Accessibility Settings.
 */
class BridgeAccessibilityService : AccessibilityService() {

    private val controlReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != ACTION_CONTROL_COMMAND) return
            when (intent.getStringExtra("action")?.lowercase()) {
                "back" -> performGlobalAction(GLOBAL_ACTION_BACK)
                "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
                "recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                "notifications" -> performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS)
                "tap" -> {
                    val x = intent.getFloatExtra("x", -1f)
                    val y = intent.getFloatExtra("y", -1f)
                    if (x >= 0f && y >= 0f) {
                        val path = Path().apply { moveTo(x, y) }
                        val stroke = GestureDescription.StrokeDescription(path, 0, 50)
                        dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
                    }
                }
            }
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        ContextCompat.registerReceiver(
            this,
            controlReceiver,
            IntentFilter(ACTION_CONTROL_COMMAND),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {}

    override fun onInterrupt() {}

    override fun onDestroy() {
        try {
            unregisterReceiver(controlReceiver)
        } catch (_: Exception) {
        }
        super.onDestroy()
    }

    companion object {
        const val ACTION_CONTROL_COMMAND = "org.bridgelink.mobile.android.CONTROL_COMMAND"
    }
}
