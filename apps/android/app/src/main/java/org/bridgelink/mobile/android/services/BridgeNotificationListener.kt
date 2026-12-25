package org.bridgelink.mobile.android.services

import android.app.Notification
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.content.ContextCompat

/**
 * Runs in isolated `:pnsvc` process so notification listener crashes or restarts never disturb
 * the encrypted transport session in the main process.
 */
class BridgeNotificationListener : NotificationListenerService() {

    private val dismissReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == ACTION_DISMISS_NOTIF) {
                val key = intent.getStringExtra("id") ?: return
                try {
                    cancelNotification(key)
                } catch (_: Exception) {
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        ContextCompat.registerReceiver(
            this,
            dismissReceiver,
            IntentFilter(ACTION_DISMISS_NOTIF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(dismissReceiver)
        } catch (_: Exception) {
        }
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return
        val pkg = sbn.packageName ?: return
        // Skip own notifications and persistent ongoing system noise.
        if (pkg == packageName || sbn.isOngoing) return
        val notif = sbn.notification ?: return
        if (notif.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
        if (notif.flags and Notification.FLAG_ONGOING_EVENT != 0) return
        if (notif.visibility == Notification.VISIBILITY_SECRET) return

        val extras = notif.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val body = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?: extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: ""
        if (title.isBlank() && body.isBlank()) return

        val appName = try {
            val ai = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(ai).toString()
        } catch (_: Exception) {
            pkg
        }

        val actionTitles = ArrayList<String>()
        notif.actions?.forEach { action ->
            val label = action.title?.toString()
            if (!label.isNullOrBlank()) actionTitles.add(label)
        }

        sendBroadcast(
            Intent(BridgeCompanionService.ACTION_NOTIF_POSTED).apply {
                setPackage(packageName)
                putExtra("id", sbn.key)
                putExtra("package_id", pkg)
                putExtra("app_name", appName)
                putExtra("title", title)
                putExtra("body", body)
                putExtra("priority", notif.priority)
                putExtra("category", notif.category ?: "")
                putStringArrayListExtra("actions", actionTitles)
            },
        )
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        sbn ?: return
        if (sbn.packageName == packageName) return
        sendBroadcast(
            Intent(BridgeCompanionService.ACTION_NOTIF_REMOVED).apply {
                setPackage(packageName)
                putExtra("id", sbn.key)
            },
        )
    }

    companion object {
        const val ACTION_DISMISS_NOTIF = "org.bridgelink.mobile.android.DISMISS_NOTIF"
    }
}
