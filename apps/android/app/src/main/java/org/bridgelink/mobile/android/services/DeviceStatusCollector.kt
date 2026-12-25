package org.bridgelink.mobile.android.services

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import org.json.JSONObject

/**
 * Collects live Android device telemetry strictly for local-first status sync to the paired desktop.
 */
class DeviceStatusCollector(private val context: Context) {

    fun collect(): JSONObject {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (level >= 0 && scale > 0) (level * 100) / scale else -1
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNetwork = cm?.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val wifiConnected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        val ringerMode = when (am?.ringerMode) {
            AudioManager.RINGER_MODE_SILENT -> "silent"
            AudioManager.RINGER_MODE_VIBRATE -> "vibrate"
            AudioManager.RINGER_MODE_NORMAL -> "normal"
            else -> "unknown"
        }
        val mediaVol = am?.getStreamVolume(AudioManager.STREAM_MUSIC) ?: 0
        val mediaMax = am?.getStreamMaxVolume(AudioManager.STREAM_MUSIC) ?: 1
        val ringVol = am?.getStreamVolume(AudioManager.STREAM_RING) ?: 0
        val ringMax = am?.getStreamMaxVolume(AudioManager.STREAM_RING) ?: 1

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        val dndEnabled = when (nm?.currentInterruptionFilter) {
            NotificationManager.INTERRUPTION_FILTER_NONE,
            NotificationManager.INTERRUPTION_FILTER_PRIORITY,
            NotificationManager.INTERRUPTION_FILTER_ALARMS,
            -> true
            else -> false
        }

        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val screenLocked = km?.isKeyguardLocked ?: false
        val screenInteractive = pm?.isInteractive ?: false

        return JSONObject().apply {
            put("device_model", Build.MODEL ?: "Android")
            put("android_version", Build.VERSION.RELEASE ?: "")
            put("battery_pct", batteryPct)
            put("charging", isCharging)
            put("wifi_connected", wifiConnected)
            put("ringer_mode", ringerMode)
            put("dnd_enabled", dndEnabled)
            put("media_volume_pct", if (mediaMax > 0) (mediaVol * 100) / mediaMax else 0)
            put("ring_volume_pct", if (ringMax > 0) (ringVol * 100) / ringMax else 0)
            put("screen_locked", screenLocked)
            put("screen_on", screenInteractive)
            put("ts_ms", System.currentTimeMillis())
        }
    }
}

/**
 * Plays the system ringtone / alarm when the paired desktop sends `ring.start`, with a safety
 * auto-stop timeout so the phone never rings indefinitely.
 */
class RingPlayer(private val context: Context) {
    private val handler = Handler(Looper.getMainLooper())
    private var ringtone: Ringtone? = null
    private val autoStopRunnable = Runnable { stop() }

    @Synchronized
    fun start(maxDurationMs: Long = 30_000L) {
        stop()
        try {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            val rt = RingtoneManager.getRingtone(context, uri) ?: return
            rt.audioAttributes = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_ALARM)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                rt.isLooping = true
            }
            rt.play()
            ringtone = rt
            handler.postDelayed(autoStopRunnable, maxDurationMs)
        } catch (_: Exception) {
            ringtone = null
        }
    }

    @Synchronized
    fun stop() {
        handler.removeCallbacks(autoStopRunnable)
        try {
            ringtone?.stop()
        } catch (_: Exception) {
        }
        ringtone = null
    }
}
