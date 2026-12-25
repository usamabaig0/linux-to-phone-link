package org.bridgelink.mobile.android.ui

import android.Manifest
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.bridgelink.mobile.android.R
import org.bridgelink.mobile.android.crypto.BridgeCrypto
import org.bridgelink.mobile.android.net.BridgeProtocol
import org.bridgelink.mobile.android.net.DiscoveredDesktop
import org.bridgelink.mobile.android.net.NsdDiscovery
import org.bridgelink.mobile.android.net.SessionState
import org.bridgelink.mobile.android.services.BridgeAccessibilityService
import org.bridgelink.mobile.android.services.BridgeCompanionService
import org.bridgelink.mobile.android.services.BridgeNotificationListener

class MainActivity : AppCompatActivity(), BridgeCompanionService.UiCallback {

    private var service: BridgeCompanionService? = null
    private var bound = false
    private lateinit var nsdDiscovery: NsdDiscovery
    private val discoveredMap = LinkedHashMap<String, DiscoveredDesktop>()
    private val logLines = ArrayDeque<String>()
    private var pendingDeepLinkUri: String? = null

    private lateinit var tvStateBadge: TextView
    private lateinit var tvPeerName: TextView
    private lateinit var tvPeerDetails: TextView
    private lateinit var tvDeviceId: TextView
    private lateinit var containerDiscovered: LinearLayout
    private lateinit var tvNoDiscovered: TextView
    private lateinit var etPairUri: EditText
    private lateinit var etHostPort: EditText
    private lateinit var etPin: EditText
    private lateinit var etShareText: EditText
    private lateinit var tvPermNotifAccess: TextView
    private lateinit var tvPermPostNotif: TextView
    private lateinit var tvPermAccessibility: TextView
    private lateinit var tvActivityLog: TextView

    private val postNotifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        appendLog(if (granted) "POST_NOTIFICATIONS granted." else "POST_NOTIFICATIONS denied.")
        refreshPermissionStatus()
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? BridgeCompanionService.LocalBinder)?.service ?: return
            service = svc
            bound = true
            tvDeviceId.text = "Device ID: ${svc.client.localDeviceId}"
            logLines.clear()
            svc.addUiCallback(this@MainActivity)
            pendingDeepLinkUri?.let { uri ->
                pendingDeepLinkUri = null
                promptConfirmDeepLinkPairing(uri)
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            bound = false
            service = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStateBadge = findViewById(R.id.tvStateBadge)
        tvPeerName = findViewById(R.id.tvPeerName)
        tvPeerDetails = findViewById(R.id.tvPeerDetails)
        tvDeviceId = findViewById(R.id.tvDeviceId)
        containerDiscovered = findViewById(R.id.containerDiscovered)
        tvNoDiscovered = findViewById(R.id.tvNoDiscovered)
        etPairUri = findViewById(R.id.etPairUri)
        etHostPort = findViewById(R.id.etHostPort)
        etPin = findViewById(R.id.etPin)
        etShareText = findViewById(R.id.etShareText)
        tvPermNotifAccess = findViewById(R.id.tvPermNotifAccess)
        tvPermPostNotif = findViewById(R.id.tvPermPostNotif)
        tvPermAccessibility = findViewById(R.id.tvPermAccessibility)
        tvActivityLog = findViewById(R.id.tvActivityLog)

        wireButtons()

        nsdDiscovery = NsdDiscovery(
            context = this,
            onDesktopFound = { desktop ->
                runOnUiThread {
                    discoveredMap[desktop.serviceName] = desktop
                    renderDiscoveredDesktops()
                }
            },
            onDesktopLost = { serviceName ->
                runOnUiThread {
                    discoveredMap.remove(serviceName)
                    renderDiscoveredDesktops()
                }
            },
            onLog = { line ->
                runOnUiThread { appendLog(line) }
            },
        )

        val svcIntent = Intent(this, BridgeCompanionService::class.java)
        startForegroundService(svcIntent)
        bindService(svcIntent, serviceConnection, Context.BIND_AUTO_CREATE)

        captureIncomingDeepLink(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        captureIncomingDeepLink(intent)
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionStatus()
        nsdDiscovery.start()
    }

    override fun onPause() {
        nsdDiscovery.stop()
        super.onPause()
    }

    override fun onDestroy() {
        service?.removeUiCallback(this)
        if (bound) {
            try {
                unbindService(serviceConnection)
            } catch (_: Exception) {
            }
            bound = false
        }
        super.onDestroy()
    }

    private fun wireButtons() {
        findViewById<Button>(R.id.btnScanLan).setOnClickListener {
            discoveredMap.clear()
            renderDiscoveredDesktops()
            nsdDiscovery.start()
        }

        findViewById<Button>(R.id.btnPairUri).setOnClickListener {
            val uri = etPairUri.text.toString().trim()
            if (uri.isEmpty()) {
                Toast.makeText(this, "Paste a bridgelink://pair?... URI first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            handlePairingUri(uri)
        }

        findViewById<Button>(R.id.btnPairPin).setOnClickListener {
            val hostPort = etHostPort.text.toString().trim()
            val pin = etPin.text.toString().trim()
            if (hostPort.isEmpty() || pin.length != 6) {
                Toast.makeText(this, "Enter host:port and a 6-digit PIN", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            try {
                val (host, port) = BridgeProtocol.parseEndpoint(hostPort)
                service?.client?.pairWithPin(host, port, pin)
                    ?: appendLog("Service not ready yet.")
            } catch (exc: Exception) {
                appendLog("PIN pair error: ${exc.message}")
            }
        }

        findViewById<Button>(R.id.btnSendStatus).setOnClickListener {
            service?.sendStatusNow()
        }

        findViewById<Button>(R.id.btnPingRing).setOnClickListener {
            val svc = service ?: return@setOnClickListener
            if (svc.client.state == SessionState.CONNECTED) {
                svc.client.sendRingStart()
                appendLog("Sent ping/ring command to desktop.")
            } else {
                appendLog("Not connected.")
            }
        }

        findViewById<Button>(R.id.btnSendText).setOnClickListener {
            val text = etShareText.text.toString()
            if (text.isBlank()) return@setOnClickListener
            service?.shareTextOrUrl(text)
            etShareText.setText("")
        }

        findViewById<Button>(R.id.btnSendClipboard).setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clip = cm?.primaryClip
            if (clip == null || clip.itemCount <= 0) {
                Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val extras = clip.description?.extras
            val isSensitive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
            } else {
                extras?.getBoolean("android.content.extra.IS_SENSITIVE", false) == true
            }
            if (isSensitive) {
                appendLog("Refused to send sensitive clipboard content.")
                Toast.makeText(this, "Sensitive clipboard content blocked", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val text = clip.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
            if (text.isBlank()) {
                Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            service?.shareTextOrUrl(text)
        }

        findViewById<Button>(R.id.btnReconnect).setOnClickListener {
            service?.client?.reconnectLastPeer()
        }

        findViewById<Button>(R.id.btnUnpair).setOnClickListener {
            service?.client?.sendUnpair()
        }

        findViewById<Button>(R.id.btnOpenNotifAccess).setOnClickListener {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }

        findViewById<Button>(R.id.btnOpenPostNotif).setOnClickListener {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                postNotifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                startActivity(
                    Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                        putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                    },
                )
            }
        }

        findViewById<Button>(R.id.btnOpenAccessibility).setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
    }

    private fun captureIncomingDeepLink(intent: Intent?) {
        val data = intent?.data ?: return
        if (intent.action == Intent.ACTION_VIEW && data.scheme == "bridgelink" && data.host == "pair") {
            val uriStr = data.toString()
            etPairUri.setText(uriStr)
            if (service != null) {
                promptConfirmDeepLinkPairing(uriStr)
            } else {
                pendingDeepLinkUri = uriStr
            }
        }
    }

    private fun promptConfirmDeepLinkPairing(uriStr: String) {
        val payload = try {
            BridgeProtocol.parsePairingUri(uriStr)
        } catch (exc: Exception) {
            appendLog("Invalid pairing deep link: ${exc.message}")
            Toast.makeText(this, "Invalid pairing link", Toast.LENGTH_SHORT).show()
            return
        }
        val nowSec = System.currentTimeMillis() / 1000L
        if (payload.expiresAtEpochSec > 0L && nowSec > payload.expiresAtEpochSec) {
            appendLog("Ignored expired pairing deep link.")
            Toast.makeText(this, "Pairing link has expired", Toast.LENGTH_SHORT).show()
            return
        }
        val fingerprint = try {
            BridgeCrypto.computeDeviceId(BridgeCrypto.b64d(payload.publicKeySpkiB64)).take(13)
        } catch (_: Exception) {
            "unknown"
        }
        val endpointsSummary = payload.endpoints.joinToString(", ").ifBlank { "none" }
        AlertDialog.Builder(this)
            .setTitle("Pair with ${payload.deviceName}?")
            .setMessage(
                "Endpoint: $endpointsSummary\n" +
                    "Key fingerprint: $fingerprint\n\n" +
                    "Only pair with a Linux to Phone Link desktop you trust and control.",
            )
            .setPositiveButton("Pair") { _, _ -> handlePairingUri(uriStr) }
            .setNegativeButton("Cancel") { _, _ -> appendLog("Cancelled deep-link pairing.") }
            .show()
    }

    private fun handlePairingUri(uri: String) {
        try {
            service?.client?.pairWithUri(uri)
        } catch (exc: Exception) {
            appendLog("Invalid pairing URI: ${exc.message}")
            Toast.makeText(this, "Invalid pairing URI", Toast.LENGTH_SHORT).show()
        }
    }

    private fun renderDiscoveredDesktops() {
        containerDiscovered.removeAllViews()
        if (discoveredMap.isEmpty()) {
            tvNoDiscovered.visibility = View.VISIBLE
            return
        }
        tvNoDiscovered.visibility = View.GONE
        for (desktop in discoveredMap.values) {
            val row = Button(this).apply {
                text = "${desktop.serviceName} (${desktop.host}:${desktop.port})"
                isAllCaps = false
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
                setBackgroundResource(R.drawable.bg_input)
                setPadding(24, 16, 24, 16)
                setOnClickListener {
                    etHostPort.setText("${desktop.host}:${desktop.port}")
                    appendLog("Selected ${desktop.serviceName} at ${desktop.host}:${desktop.port}")
                }
            }
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = 8
            }
            containerDiscovered.addView(row, lp)
        }
    }

    private fun refreshPermissionStatus() {
        val notifAccess = isNotificationListenerEnabled()
        tvPermNotifAccess.text = "Notification Access: ${if (notifAccess) "Enabled" else "Off"}"

        val postGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        tvPermPostNotif.text = "Post Notifications: ${if (postGranted) "Granted" else "Needed"}"

        val accEnabled = isAccessibilityServiceEnabled()
        tvPermAccessibility.text = "Accessibility (optional): ${if (accEnabled) "Enabled" else "Off"}"
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val flat = Settings.Secure.getString(contentResolver, "enabled_notification_listeners") ?: return false
        val target = ComponentName(this, BridgeNotificationListener::class.java).flattenToString()
        return flat.split(":").any { it.equals(target, ignoreCase = true) }
    }

    private fun isAccessibilityServiceEnabled(): Boolean {
        val flat = Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            ?: return false
        val target = ComponentName(this, BridgeAccessibilityService::class.java).flattenToString()
        return flat.split(":").any { it.equals(target, ignoreCase = true) }
    }

    override fun onStateUpdated(
        state: SessionState,
        peerName: String,
        sasCode: String,
        detail: String,
        batteryPct: Int,
    ) {
        runOnUiThread {
            tvStateBadge.text = state.label
            val badgeColor = when (state) {
                SessionState.CONNECTED -> R.color.status_connected
                SessionState.CONNECTING, SessionState.HANDSHAKING -> R.color.status_connecting
                SessionState.ERROR -> R.color.danger
                else -> R.color.status_offline
            }
            tvStateBadge.setTextColor(ContextCompat.getColor(this, badgeColor))

            val savedPeer = service?.store?.getPrimaryPeer()
            tvPeerName.text = when {
                peerName.isNotBlank() -> peerName
                savedPeer != null -> "${savedPeer.name} (saved)"
                else -> "No paired desktop"
            }
            val sasText = if (sasCode.isNotBlank()) sasCode else "—"
            val battText = if (batteryPct >= 0) "$batteryPct%" else "—"
            tvPeerDetails.text = "SAS: $sasText  |  Battery: $battText"
        }
    }

    override fun onLogLine(line: String) {
        runOnUiThread { appendLog(line) }
    }

    private fun appendLog(line: String) {
        logLines.addLast(line)
        while (logLines.size > 14) logLines.removeFirst()
        tvActivityLog.text = logLines.joinToString("\n")
    }
}
