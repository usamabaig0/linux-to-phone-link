package org.bridgelink.mobile.android.services

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.media.AudioManager
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.KeyEvent
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.bridgelink.mobile.android.R
import org.bridgelink.mobile.android.net.BridgeClient
import org.bridgelink.mobile.android.net.BridgeClientListener
import org.bridgelink.mobile.android.net.Envelope
import org.bridgelink.mobile.android.net.EnvelopeType
import org.bridgelink.mobile.android.net.FeatureDomain
import org.bridgelink.mobile.android.net.SessionState
import org.bridgelink.mobile.android.storage.BridgeStore
import org.bridgelink.mobile.android.ui.MainActivity
import org.json.JSONObject
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Foreground service hosting the active encrypted Link to Linux TCP session, periodic status updates,
 * internal IPC receivers from isolated `:pnsvc` and `:accsvc` processes, and command dispatch.
 */
class BridgeCompanionService : Service(), BridgeClientListener {

    inner class LocalBinder : Binder() {
        val service: BridgeCompanionService
            get() = this@BridgeCompanionService
    }

    interface UiCallback {
        fun onStateUpdated(state: SessionState, peerName: String, sasCode: String, detail: String, batteryPct: Int)
        fun onLogLine(line: String)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val binder = LocalBinder()
    private val uiCallbacks = CopyOnWriteArrayList<UiCallback>()
    private val recentLogs = ArrayDeque<String>()
    private val statusScheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()

    lateinit var store: BridgeStore
        private set
    lateinit var client: BridgeClient
        private set
    private lateinit var statusCollector: DeviceStatusCollector
    private lateinit var ringPlayer: RingPlayer

    @Volatile
    var lastBatteryPct: Int = -1
        private set

    private val internalReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                ACTION_NOTIF_POSTED -> handleLocalNotifPosted(intent)
                ACTION_NOTIF_REMOVED -> handleLocalNotifRemoved(intent)
                ACTION_TILE_TOGGLE -> {
                    if (client.state == SessionState.CONNECTED) {
                        sendStatusNow()
                    } else {
                        client.reconnectLastPeer()
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        store = BridgeStore(applicationContext)
        statusCollector = DeviceStatusCollector(applicationContext)
        ringPlayer = RingPlayer(applicationContext)
        client = BridgeClient(store = store, listener = this)

        createNotificationChannel()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, buildForegroundNotification("Offline"), fgsType)
        } catch (exc: SecurityException) {
            onLog("Foreground service start denied: ${exc.message}")
        } catch (exc: IllegalStateException) {
            onLog("Foreground service start deferred: ${exc.message}")
        }

        store.storeLoadError?.let { err ->
            onLog("WARNING: Encrypted store unreadable ($err); preserved read-only.")
        }

        val filter = IntentFilter().apply {
            addAction(ACTION_NOTIF_POSTED)
            addAction(ACTION_NOTIF_REMOVED)
            addAction(ACTION_TILE_TOGGLE)
        }
        ContextCompat.registerReceiver(
            this,
            internalReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )

        statusScheduler.scheduleAtFixedRate({
            try {
                val status = statusCollector.collect()
                lastBatteryPct = status.optInt("battery_pct", -1)
                if (client.state == SessionState.CONNECTED) {
                    client.sendDeviceStatus(status)
                }
            } catch (_: Exception) {
            }
        }, 5, 60, TimeUnit.SECONDS)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_RECONNECT -> client.reconnectLastPeer()
            ACTION_PAIR_URI -> {
                val uri = intent.getStringExtra(EXTRA_URI)
                if (!uri.isNullOrBlank()) {
                    try {
                        client.pairWithUri(uri)
                    } catch (exc: Exception) {
                        onLog("Invalid pairing URI: ${exc.message}")
                    }
                }
            }
            ACTION_SHARE_TEXT -> {
                val text = intent.getStringExtra(EXTRA_TEXT) ?: ""
                val title = intent.getStringExtra(EXTRA_TITLE) ?: ""
                if (text.isNotBlank()) shareTextOrUrl(text, title)
            }
            ACTION_SHARE_FILE_META -> {
                val filename = intent.getStringExtra(EXTRA_FILENAME) ?: "shared_file"
                val mimeType = intent.getStringExtra(EXTRA_MIME_TYPE) ?: "application/octet-stream"
                val totalBytes = intent.getLongExtra(EXTRA_TOTAL_BYTES, 0L)
                shareFileMetadata(filename, mimeType, totalBytes)
            }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        try {
            unregisterReceiver(internalReceiver)
        } catch (_: Exception) {
        }
        ringPlayer.stop()
        statusScheduler.shutdownNow()
        client.shutdown()
        super.onDestroy()
    }

    fun addUiCallback(cb: UiCallback) {
        uiCallbacks.add(cb)
        cb.onStateUpdated(client.state, client.peerName, client.sasCode, "", lastBatteryPct)
        synchronized(recentLogs) {
            recentLogs.forEach { cb.onLogLine(it) }
        }
    }

    fun removeUiCallback(cb: UiCallback) {
        uiCallbacks.remove(cb)
    }

    fun sendStatusNow() {
        val status = statusCollector.collect()
        lastBatteryPct = status.optInt("battery_pct", -1)
        if (client.state == SessionState.CONNECTED) {
            client.sendDeviceStatus(status)
            onLog("Sent device.status (battery ${lastBatteryPct}%)")
        } else {
            onLog("Not connected; local battery is ${lastBatteryPct}%.")
        }
    }

    fun shareTextOrUrl(text: String, title: String = "") {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        if (client.state != SessionState.CONNECTED) {
            onLog("Cannot share while disconnected.")
            return
        }
        val lower = trimmed.lowercase()
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            client.sendUriShare(trimmed, title)
            onLog("Shared URL to desktop.")
        } else {
            client.sendClipboard(trimmed, isSensitive = false)
            store.recordClipboard(trimmed, System.currentTimeMillis())
            onLog("Sent text to desktop clipboard.")
        }
    }

    fun shareFileMetadata(filename: String, mimeType: String, totalBytes: Long) {
        if (client.state != SessionState.CONNECTED) {
            onLog("Cannot share file metadata while disconnected.")
            return
        }
        val safeName = filename.replace('/', '_').replace('\\', '_').replace("..", "_").ifBlank { "shared_file" }
        val transferId = java.util.UUID.randomUUID().toString()
        client.sendAsync(
            Envelope(
                type = EnvelopeType.REQUEST,
                domain = FeatureDomain.FILE_TRANSFER,
                command = "transfer.meta",
                payload = JSONObject().apply {
                    put("transfer_id", transferId)
                    put("direction", "send")
                    put("filename", safeName)
                    put("mime_type", mimeType)
                    put("total_bytes", totalBytes.coerceAtLeast(0L))
                },
            ),
        )
        onLog("Shared file metadata: $safeName ($totalBytes bytes)")
    }

    private fun handleLocalNotifPosted(intent: Intent) {
        if (!store.getConsentFlag("notifications_mirror", true)) return
        val nid = intent.getStringExtra("id") ?: return
        val pkg = intent.getStringExtra("package_id") ?: "unknown"
        val appName = intent.getStringExtra("app_name") ?: pkg
        val title = intent.getStringExtra("title") ?: ""
        val body = intent.getStringExtra("body") ?: ""
        val priority = intent.getIntExtra("priority", 0)
        val category = intent.getStringExtra("category") ?: ""
        val actions = intent.getStringArrayListExtra("actions") ?: arrayListOf()

        store.recordNotification(title, body, appName, System.currentTimeMillis())
        if (client.state != SessionState.CONNECTED) return

        val actionsJson = org.json.JSONArray().also { arr ->
            actions.forEach { arr.put(it) }
        }
        client.sendAsync(
            Envelope(
                type = EnvelopeType.EVENT,
                domain = FeatureDomain.NOTIFICATIONS,
                command = "notif.posted",
                payload = JSONObject().apply {
                    put("id", nid)
                    put("package_id", pkg)
                    put("app_name", appName)
                    put("title", title)
                    put("body", body)
                    put("priority", priority)
                    put("category", category)
                    put("actions", actionsJson)
                },
            ),
        )
    }

    private fun handleLocalNotifRemoved(intent: Intent) {
        val nid = intent.getStringExtra("id") ?: return
        if (client.state != SessionState.CONNECTED) return
        client.sendAsync(
            Envelope(
                type = EnvelopeType.EVENT,
                domain = FeatureDomain.NOTIFICATIONS,
                command = "notif.removed",
                payload = JSONObject().apply {
                    put("id", nid)
                },
            ),
        )
    }

    override fun onStateChanged(state: SessionState, peerName: String, sasCode: String, detail: String) {
        lastConnectedState = (state == SessionState.CONNECTED)
        lastPeerName = peerName

        val summary = when (state) {
            SessionState.CONNECTED -> "Connected to ${peerName.ifBlank { "Linux to Phone Link" }}"
            SessionState.CONNECTING -> "Connecting..."
            SessionState.HANDSHAKING -> "Verifying keys..."
            SessionState.DISCONNECTED -> "Disconnected"
            SessionState.ERROR -> "Error: $detail"
            SessionState.UNPAIRED -> "Not paired"
        }
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        nm?.notify(NOTIF_ID, buildForegroundNotification(summary))

        sendBroadcast(
            Intent(ACTION_STATE_CHANGED).apply {
                setPackage(packageName)
                putExtra("connected", state == SessionState.CONNECTED)
                putExtra("peer_name", peerName)
            },
        )
        uiCallbacks.forEach { it.onStateUpdated(state, peerName, sasCode, detail, lastBatteryPct) }
    }

    override fun onCommand(envelope: Envelope) {
        val cmd = envelope.command
        val payload = envelope.payload
        when {
            envelope.domain == FeatureDomain.RING_MY_PHONE && cmd == "ring.start" -> {
                ringPlayer.start()
                onLog("Ring started by desktop.")
                replyRingStatus(envelope.messageId, ringing = true)
            }
            envelope.domain == FeatureDomain.RING_MY_PHONE && cmd == "ring.stop" -> {
                ringPlayer.stop()
                onLog("Ring stopped by desktop.")
                replyRingStatus(envelope.messageId, ringing = false)
            }
            envelope.domain == FeatureDomain.DEVICE_INFO && cmd == "device.status" -> {
                sendStatusNow()
            }
            envelope.domain == FeatureDomain.NOTIFICATIONS && cmd == "notif.dismiss" -> {
                val nid = payload.optString("id", "")
                if (nid.isNotEmpty()) {
                    sendBroadcast(
                        Intent(BridgeNotificationListener.ACTION_DISMISS_NOTIF).apply {
                            setPackage(packageName)
                            putExtra("id", nid)
                        },
                    )
                    onLog("Dismissed notification $nid")
                }
            }
            envelope.domain == FeatureDomain.MEDIA_CONTROL && cmd == "media.command" -> {
                handleMediaCommand(payload.optString("action", ""))
            }
            envelope.domain == FeatureDomain.SHARED_CONTENT && cmd == "clipboard.update" -> {
                if (payload.optBoolean("is_sensitive_flagged", false)) {
                    onLog("Dropped flagged sensitive clipboard entry.")
                    return
                }
                val text = payload.optString("text", "")
                if (text.isNotEmpty()) {
                    store.recordClipboard(text, System.currentTimeMillis())
                    mainHandler.post {
                        try {
                            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("Link to Linux", text))
                            onLog("Clipboard updated from desktop (${text.length} chars).")
                        } catch (exc: Exception) {
                            onLog("Clipboard write failed: ${exc.message}")
                        }
                    }
                }
            }
            envelope.domain == FeatureDomain.REMOTE_CONTROL && cmd == "control.command" -> {
                val action = payload.optString("action", "")
                if (action.isNotEmpty()) {
                    sendBroadcast(
                        Intent(BridgeAccessibilityService.ACTION_CONTROL_COMMAND).apply {
                            setPackage(packageName)
                            putExtra("action", action)
                            putExtra("x", payload.optDouble("x", -1.0).toFloat())
                            putExtra("y", payload.optDouble("y", -1.0).toFloat())
                        },
                    )
                    onLog("Forwarded remote control: $action")
                }
            }
            envelope.domain == FeatureDomain.CORE && cmd == "core.unpair" -> {
                onLog("Desktop requested unpair.")
                client.handleInboundUnpair()
            }
        }
    }

    private fun replyRingStatus(replyToId: Long, ringing: Boolean) {
        client.sendAsync(
            Envelope(
                type = EnvelopeType.RESPONSE,
                domain = FeatureDomain.RING_MY_PHONE,
                command = "ring.status",
                replyToId = replyToId,
                payload = JSONObject().apply {
                    put("ringing", ringing)
                    put("updated_ms", System.currentTimeMillis())
                },
            ),
        )
    }

    private fun handleMediaCommand(action: String) {
        val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
        val keyCode = when (action.lowercase()) {
            "play_pause", "toggle" -> KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE
            "play" -> KeyEvent.KEYCODE_MEDIA_PLAY
            "pause" -> KeyEvent.KEYCODE_MEDIA_PAUSE
            "next" -> KeyEvent.KEYCODE_MEDIA_NEXT
            "previous", "prev" -> KeyEvent.KEYCODE_MEDIA_PREVIOUS
            "volume_up" -> {
                am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_RAISE, AudioManager.FLAG_SHOW_UI)
                onLog("Media volume up")
                return
            }
            "volume_down" -> {
                am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_LOWER, AudioManager.FLAG_SHOW_UI)
                onLog("Media volume down")
                return
            }
            else -> return
        }
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, keyCode))
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_UP, keyCode))
        onLog("Media command: $action")
    }

    override fun onLog(line: String) {
        val stamped = "[${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())}] $line"
        synchronized(recentLogs) {
            recentLogs.addLast(stamped)
            while (recentLogs.size > 40) recentLogs.removeFirst()
        }
        uiCallbacks.forEach { it.onLogLine(stamped) }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.notif_channel_desc)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildForegroundNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_bridgelink_tile)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "bridgelink_connection"
        const val NOTIF_ID = 47210

        const val ACTION_NOTIF_POSTED = "org.bridgelink.mobile.android.NOTIF_POSTED"
        const val ACTION_NOTIF_REMOVED = "org.bridgelink.mobile.android.NOTIF_REMOVED"
        const val ACTION_TILE_TOGGLE = "org.bridgelink.mobile.android.TILE_TOGGLE"
        const val ACTION_STATE_CHANGED = "org.bridgelink.mobile.android.STATE_CHANGED"
        const val ACTION_RECONNECT = "org.bridgelink.mobile.android.RECONNECT"
        const val ACTION_PAIR_URI = "org.bridgelink.mobile.android.PAIR_URI"
        const val ACTION_SHARE_TEXT = "org.bridgelink.mobile.android.SHARE_TEXT"
        const val ACTION_SHARE_FILE_META = "org.bridgelink.mobile.android.SHARE_FILE_META"

        const val EXTRA_URI = "extra_uri"
        const val EXTRA_TEXT = "extra_text"
        const val EXTRA_TITLE = "extra_title"
        const val EXTRA_FILENAME = "extra_filename"
        const val EXTRA_MIME_TYPE = "extra_mime_type"
        const val EXTRA_TOTAL_BYTES = "extra_total_bytes"

        @Volatile
        var lastConnectedState: Boolean = false
            private set

        @Volatile
        var lastPeerName: String = ""
            private set
    }
}
