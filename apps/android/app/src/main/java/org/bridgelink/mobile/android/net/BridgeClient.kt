package org.bridgelink.mobile.android.net

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import org.bridgelink.mobile.android.crypto.BridgeCrypto
import org.bridgelink.mobile.android.crypto.DeviceIdentityKeys
import org.bridgelink.mobile.android.crypto.SessionCipher
import org.bridgelink.mobile.android.storage.BridgeStore
import org.bridgelink.mobile.android.storage.TrustedPeer
import org.json.JSONObject
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.LinkedList
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class SessionState(val label: String) {
    UNPAIRED("Unpaired"),
    CONNECTING("Connecting"),
    HANDSHAKING("Handshaking"),
    CONNECTED("Connected"),
    DISCONNECTED("Disconnected"),
    ERROR("Error"),
}

data class DiscoveredDesktop(
    val serviceName: String,
    val host: String,
    val port: Int,
)

interface BridgeClientListener {
    fun onStateChanged(state: SessionState, peerName: String, sasCode: String, detail: String) {}
    fun onCommand(envelope: Envelope) {}
    fun onLog(line: String) {}
}

/**
 * Mutually authenticated ECDH P-256 + ECDSA + AES-256-GCM TCP client matching
 * core/bridgelink_core/session.py:perform_client_handshake byte-for-byte.
 */
class BridgeClient(
    private val store: BridgeStore,
    private val listener: BridgeClientListener,
    private val deviceName: String = Build.MODEL.ifBlank { "Android Companion" },
    private val appVersion: String = "0.1.0",
) {
    private val identity: DeviceIdentityKeys = store.getOrCreateIdentity()
    private val executor = Executors.newCachedThreadPool()
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    private val sendLock = Any()
    private val msgIdCounter = AtomicLong(0L)
    private val connectionGen = AtomicLong(0L)
    private val running = AtomicBoolean(false)
    private val pendingPings = ConcurrentHashMap<Long, Long>()

    @Volatile
    private var socket: Socket? = null
    @Volatile
    private var outputStream: OutputStream? = null
    @Volatile
    private var cipher: SessionCipher? = null

    @Volatile
    var state: SessionState = if (store.getPrimaryPeer() != null) SessionState.DISCONNECTED else SessionState.UNPAIRED
        private set
    @Volatile
    var peerDeviceId: String = ""
        private set
    @Volatile
    var peerName: String = ""
        private set
    @Volatile
    var sasCode: String = ""
        private set
    @Volatile
    var sessionId: String = ""
        private set
    @Volatile
    var lastRttMs: Long = 0L
        private set

    val localDeviceId: String
        get() = identity.deviceId

    init {
        scheduler.scheduleAtFixedRate({
            val cutoffNs = System.nanoTime() - TimeUnit.SECONDS.toNanos(30)
            pendingPings.entries.removeIf { it.value < cutoffNs }
            if (state == SessionState.CONNECTED) {
                try {
                    sendPing()
                } catch (_: Exception) {
                    // Reader loop handles disconnect cleanup.
                }
            }
        }, 25, 25, TimeUnit.SECONDS)
    }

    private fun updateState(newState: SessionState, detail: String = "") {
        state = newState
        listener.onStateChanged(newState, peerName, sasCode, detail)
    }

    private fun sendJsonFrame(out: OutputStream, obj: JSONObject) {
        BridgeProtocol.writeFrame(out, obj.toString().toByteArray(Charsets.UTF_8))
    }

    private fun recvJsonFrame(input: InputStream): JSONObject {
        val raw = BridgeProtocol.readFrame(input)
        return JSONObject(String(raw, Charsets.UTF_8))
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, pos, p.size)
            pos += p.size
        }
        return out
    }

    fun pairWithUri(uriString: String) {
        val payload = BridgeProtocol.parsePairingUri(uriString)
        val nowSec = System.currentTimeMillis() / 1000L
        if (payload.expiresAtEpochSec > 0L && nowSec > payload.expiresAtEpochSec) {
            throw IllegalArgumentException("Pairing URI has expired")
        }
        if (payload.endpoints.isEmpty()) {
            throw IllegalArgumentException("Pairing URI has no endpoints")
        }
        val expectedSpki = BridgeCrypto.b64d(payload.publicKeySpkiB64)
        val parsedEndpoints = payload.endpoints.map { BridgeProtocol.parseEndpoint(it) }
        connectWithEndpointsAsync(
            endpoints = parsedEndpoints,
            pairingToken = payload.token,
            pairingPin = null,
            expectedServerSpki = expectedSpki,
        )
    }

    fun pairWithPin(host: String, port: Int, pin: String) {
        require(pin.length == 6 && pin.all { it.isDigit() }) { "PIN must be 6 digits" }
        connectAsync(host = host, port = port, pairingToken = null, pairingPin = pin)
    }

    fun reconnectLastPeer() {
        val peer = store.getPrimaryPeer()
        if (peer == null || peer.lastHost.isBlank()) {
            updateState(SessionState.UNPAIRED, "No saved desktop")
            listener.onLog("No paired desktop saved for reconnect.")
            return
        }
        connectAsync(host = peer.lastHost, port = peer.lastPort, pairingToken = null, pairingPin = null)
    }

    fun connectAsync(
        host: String,
        port: Int,
        pairingToken: ByteArray? = null,
        pairingPin: String? = null,
        expectedServerSpki: ByteArray? = null,
    ) {
        connectWithEndpointsAsync(
            endpoints = listOf(host to port),
            pairingToken = pairingToken,
            pairingPin = pairingPin,
            expectedServerSpki = expectedServerSpki,
        )
    }

    private fun connectWithEndpointsAsync(
        endpoints: List<Pair<String, Int>>,
        pairingToken: ByteArray? = null,
        pairingPin: String? = null,
        expectedServerSpki: ByteArray? = null,
    ) {
        val gen = connectionGen.incrementAndGet()
        executor.execute {
            if (!disconnectIfCurrentGeneration(gen, "reconnecting")) return@execute

            var lastError: Exception? = null
            for ((host, port) in endpoints) {
                if (connectionGen.get() != gen) return@execute
                var sock: Socket? = null
                try {
                    updateState(SessionState.CONNECTING, "$host:$port")
                    listener.onLog("Connecting to $host:$port...")
                    val candidate = Socket()
                    candidate.tcpNoDelay = true
                    candidate.connect(InetSocketAddress(host, port), 8000)
                    candidate.soTimeout = 0
                    sock = candidate

                    if (connectionGen.get() != gen) {
                        try {
                            candidate.close()
                        } catch (_: Exception) {
                        }
                        return@execute
                    }

                    val input = candidate.getInputStream()
                    val output = candidate.getOutputStream()

                    updateState(SessionState.HANDSHAKING, "$host:$port")
                    val mode = if (pairingToken != null || pairingPin != null) "pair" else "reconnect"
                    val eph = DeviceIdentityKeys.generate()
                    val clientNonce = BridgeCrypto.randomBytes(32)
                    val alpn = ALPN_PROTOCOL_ID

                    val clientHello = JSONObject().apply {
                        put("alpn", alpn)
                        put("v", PROTOCOL_VERSION)
                        put("mode", mode)
                        put("device_id", identity.deviceId)
                        put("name", deviceName)
                        put("os", "android")
                        put("app_version", appVersion)
                        put("id_pk", identity.publicSpkiB64())
                        put("eph_pk", eph.publicSpkiB64())
                        put("nonce", BridgeCrypto.b64e(clientNonce))
                    }
                    sendJsonFrame(output, clientHello)

                    val serverHello = recvJsonFrame(input)
                    if (serverHello.has("error")) {
                        throw SecurityException("Server rejected handshake: ${serverHello.optString("error")}")
                    }
                    if (serverHello.optString("alpn", "") != ALPN_PROTOCOL_ID) {
                        throw SecurityException("Server ALPN mismatch")
                    }
                    if (serverHello.optInt("v", -1) != PROTOCOL_VERSION) {
                        throw SecurityException("Server protocol version mismatch")
                    }

                    val srvIdPk = BridgeCrypto.b64d(serverHello.getString("id_pk"))
                    val srvEphPk = BridgeCrypto.b64d(serverHello.getString("eph_pk"))
                    val srvNonce = BridgeCrypto.b64d(serverHello.getString("nonce"))
                    val srvSig = BridgeCrypto.b64d(serverHello.getString("sig"))
                    val srvDeviceId = BridgeCrypto.computeDeviceId(srvIdPk)

                    if (srvDeviceId != serverHello.optString("device_id", "")) {
                        throw SecurityException("Server device_id mismatch")
                    }

                    if (expectedServerSpki != null && !BridgeCrypto.constantTimeEquals(expectedServerSpki, srvIdPk)) {
                        throw SecurityException("Server public key does not match pairing URI")
                    }

                    val sep = "|".toByteArray(Charsets.UTF_8)
                    val transcript = concat(
                        alpn.toByteArray(Charsets.UTF_8),
                        sep,
                        clientNonce,
                        sep,
                        srvNonce,
                        sep,
                        eph.publicSpkiDer(),
                        sep,
                        srvEphPk,
                        sep,
                        identity.publicSpkiDer(),
                        sep,
                        srvIdPk,
                    )

                    if (!DeviceIdentityKeys.verifySignature(srvIdPk, transcript, srvSig)) {
                        throw SecurityException("Server ECDSA transcript signature invalid")
                    }

                    if (mode == "reconnect") {
                        val pinned = store.getPeerSpki(srvDeviceId)
                        if (pinned == null || !BridgeCrypto.constantTimeEquals(pinned, srvIdPk)) {
                            throw SecurityException("Untrusted or changed server identity key")
                        }
                    }

                    val shared = eph.deriveSharedSecret(srvEphPk)
                    val salt = concat(clientNonce, srvNonce)
                    val sas = BridgeCrypto.computeSasCode(shared, eph.publicSpkiDer(), srvEphPk)

                    val cliSig = identity.sign(transcript)
                    val authDoc = JSONObject().apply {
                        put("sig", BridgeCrypto.b64e(cliSig))
                    }
                    if (pairingToken != null) {
                        val proof = BridgeCrypto.hkdfSha256(shared, salt, "pair-token-proof".toByteArray(Charsets.UTF_8), 32)
                        authDoc.put("pair_mac", BridgeCrypto.b64e(BridgeCrypto.hmacSha256(pairingToken, concat(proof, srvIdPk))))
                    } else if (pairingPin != null) {
                        val proof = BridgeCrypto.hkdfSha256(shared, salt, "pair-pin-proof".toByteArray(Charsets.UTF_8), 32)
                        authDoc.put(
                            "pin_mac",
                            BridgeCrypto.b64e(BridgeCrypto.hmacSha256(pairingPin.toByteArray(Charsets.UTF_8), concat(proof, srvIdPk))),
                        )
                    }
                    sendJsonFrame(output, authDoc)

                    val ack = recvJsonFrame(input)
                    if (!ack.optBoolean("ok", false)) {
                        throw SecurityException("Server denied auth: ${ack.optString("error", "unknown")}")
                    }

                    if (connectionGen.get() != gen) {
                        try {
                            candidate.close()
                        } catch (_: Exception) {
                        }
                        return@execute
                    }

                    val resolvedName = serverHello.optString("name", "Linux Desktop")
                    val resolvedOs = serverHello.optString("os", "linux")
                    store.upsertPeer(
                        TrustedPeer(
                            deviceId = srvDeviceId,
                            name = resolvedName,
                            os = resolvedOs,
                            spkiB64 = BridgeCrypto.b64e(srvIdPk),
                            lastHost = host,
                            lastPort = port,
                        ),
                    )

                    synchronized(sendLock) {
                        if (connectionGen.get() != gen) {
                            try {
                                candidate.close()
                            } catch (_: Exception) {
                            }
                            return@execute
                        }
                        cipher = SessionCipher.fromHandshake(shared, salt, isInitiator = true, infoPrefix = alpn)
                        socket = candidate
                        outputStream = output
                        peerDeviceId = srvDeviceId
                        peerName = resolvedName
                        sasCode = sas
                        sessionId = ack.optString("session_id", "")
                        running.set(true)
                    }

                    updateState(SessionState.CONNECTED, "$host:$port")
                    listener.onLog("Connected to $resolvedName (SAS $sas)")
                    sendHello()
                    readLoop(gen, candidate, input)
                    return@execute
                } catch (sec: SecurityException) {
                    // Never fall back to another endpoint after a cryptographic/auth failure.
                    try {
                        sock?.close()
                    } catch (_: Exception) {
                    }
                    lastError = sec
                    break
                } catch (exc: Exception) {
                    try {
                        sock?.close()
                    } catch (_: Exception) {
                    }
                    lastError = exc
                    if (endpoints.size > 1 && connectionGen.get() == gen) {
                        listener.onLog("Endpoint $host:$port failed (${exc.message}); trying next...")
                    }
                }
            }

            if (connectionGen.get() == gen) {
                val msg = lastError?.message ?: "connection_failed"
                listener.onLog("Connection failed: $msg")
                disconnectForGeneration(gen, "error")
                updateState(SessionState.ERROR, msg)
            }
        }
    }

    private fun readLoop(gen: Long, expectedSocket: Socket, input: InputStream) {
        var reason = "closed"
        try {
            while (running.get() && connectionGen.get() == gen && socket === expectedSocket) {
                val activeCipher = synchronized(sendLock) { cipher } ?: break
                val sealed = BridgeProtocol.readFrame(input)
                val plain = activeCipher.open(sealed)
                val env = Envelope.fromBytes(plain)
                when (env.type) {
                    EnvelopeType.HEARTBEAT_PING -> {
                        send(
                            Envelope(
                                type = EnvelopeType.HEARTBEAT_PONG,
                                domain = FeatureDomain.CORE,
                                command = "core.pong",
                                replyToId = env.messageId,
                            ),
                        )
                    }
                    EnvelopeType.HEARTBEAT_PONG -> {
                        val sentNs = pendingPings.remove(env.replyToId)
                        if (sentNs != null) {
                            lastRttMs = (System.nanoTime() - sentNs) / 1_000_000L
                        }
                    }
                    else -> listener.onCommand(env)
                }
            }
        } catch (_: EOFException) {
            reason = "peer_disconnected"
        } catch (exc: Exception) {
            if (running.get() && connectionGen.get() == gen) {
                reason = "error:${exc.message}"
                listener.onLog("Read loop ended: ${exc.message}")
            }
        } finally {
            disconnectForGeneration(gen, reason)
        }
    }

    fun send(env: Envelope) {
        synchronized(sendLock) {
            val activeCipher = cipher ?: throw IllegalStateException("Not connected")
            val out = outputStream ?: throw IllegalStateException("Not connected")
            if (env.messageId == 0L) {
                env.messageId = msgIdCounter.incrementAndGet()
            }
            val sealed = activeCipher.seal(env.toBytes())
            BridgeProtocol.writeFrame(out, sealed)
        }
    }

    fun sendAsync(env: Envelope) {
        executor.execute {
            try {
                send(env)
            } catch (exc: Exception) {
                listener.onLog("Send ${env.command} failed: ${exc.message}")
            }
        }
    }

    fun sendPing() {
        val mid = msgIdCounter.incrementAndGet()
        pendingPings[mid] = System.nanoTime()
        send(
            Envelope(
                type = EnvelopeType.HEARTBEAT_PING,
                domain = FeatureDomain.CORE,
                command = "core.ping",
                messageId = mid,
            ),
        )
    }

    fun sendHello() {
        sendAsync(
            Envelope(
                type = EnvelopeType.REQUEST,
                domain = FeatureDomain.CORE,
                command = "core.hello",
                payload = JSONObject().apply {
                    put("device_id", identity.deviceId)
                    put("name", deviceName)
                    put("os", "android")
                    put("app_version", appVersion)
                },
            ),
        )
    }

    fun sendDeviceStatus(statusPayload: JSONObject) {
        sendAsync(
            Envelope(
                type = EnvelopeType.EVENT,
                domain = FeatureDomain.DEVICE_INFO,
                command = "device.status",
                payload = statusPayload,
            ),
        )
    }

    fun sendClipboard(text: String, isSensitive: Boolean = false) {
        sendAsync(
            Envelope(
                type = EnvelopeType.REQUEST,
                domain = FeatureDomain.SHARED_CONTENT,
                command = "clipboard.update",
                payload = JSONObject().apply {
                    put("text", text)
                    put("mime_type", "text/plain")
                    put("is_sensitive_flagged", isSensitive)
                },
            ),
        )
    }

    fun sendUriShare(uri: String, title: String = "") {
        sendAsync(
            Envelope(
                type = EnvelopeType.REQUEST,
                domain = FeatureDomain.SHARED_CONTENT,
                command = "uri.share",
                payload = JSONObject().apply {
                    put("uri", uri)
                    put("title", title)
                    put("source_app_id", "org.bridgelink.mobile.android")
                },
            ),
        )
    }

    fun sendRingStart() {
        sendAsync(
            Envelope(
                type = EnvelopeType.REQUEST,
                domain = FeatureDomain.RING_MY_PHONE,
                command = "ring.start",
                payload = JSONObject(),
            ),
        )
    }

    fun sendUnpair() {
        val currentPeer = peerDeviceId.ifBlank { store.getPrimaryPeer()?.deviceId ?: "" }
        executor.execute {
            try {
                if (state == SessionState.CONNECTED) {
                    send(
                        Envelope(
                            type = EnvelopeType.REQUEST,
                            domain = FeatureDomain.CORE,
                            command = "core.unpair",
                            payload = JSONObject(),
                        ),
                    )
                }
            } catch (_: Exception) {
                // Local unpair must always succeed even if peer is offline.
            } finally {
                clearLocalTrustAndDisconnect(currentPeer, "Peer unpaired and local trust cleared.")
            }
        }
    }

    /** Clears local trust & disconnects when the remote peer initiated `core.unpair` (no echo). */
    fun handleInboundUnpair() {
        val currentPeer = peerDeviceId.ifBlank { store.getPrimaryPeer()?.deviceId ?: "" }
        executor.execute {
            clearLocalTrustAndDisconnect(currentPeer, "Desktop unpaired; local trust cleared.")
        }
    }

    private fun clearLocalTrustAndDisconnect(currentPeer: String, logMessage: String) {
        if (currentPeer.isNotEmpty()) {
            store.removePeer(currentPeer)
        }
        peerDeviceId = ""
        peerName = ""
        sasCode = ""
        connectionGen.incrementAndGet()
        disconnectCurrentLockedOrNull("unpaired")
        updateState(SessionState.UNPAIRED, "Unpaired")
        listener.onLog(logMessage)
    }

    fun disconnect(reason: String = "local_close") {
        connectionGen.incrementAndGet()
        disconnectCurrentLockedOrNull(reason)
    }

    private fun disconnectForGeneration(gen: Long, reason: String) {
        disconnectIfCurrentGeneration(gen, reason)
    }

    private fun disconnectIfCurrentGeneration(gen: Long, reason: String): Boolean {
        val sock: Socket?
        val wasRunning: Boolean
        synchronized(sendLock) {
            if (connectionGen.get() != gen) return false
            wasRunning = running.getAndSet(false)
            cipher = null
            outputStream = null
            pendingPings.clear()
            sock = socket
            socket = null
        }
        if (sock != null) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
        if (wasRunning && reason != "reconnecting" && reason != "unpaired") {
            val next = if (store.getPrimaryPeer() != null) SessionState.DISCONNECTED else SessionState.UNPAIRED
            updateState(next, reason)
            listener.onLog("Disconnected ($reason)")
        }
        return true
    }

    private fun disconnectCurrentLockedOrNull(reason: String) {
        val sock: Socket?
        val wasRunning: Boolean
        synchronized(sendLock) {
            wasRunning = running.getAndSet(false)
            cipher = null
            outputStream = null
            pendingPings.clear()
            sock = socket
            socket = null
        }
        if (sock != null) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
        if (wasRunning && reason != "reconnecting" && reason != "unpaired") {
            val next = if (store.getPrimaryPeer() != null) SessionState.DISCONNECTED else SessionState.UNPAIRED
            updateState(next, reason)
            listener.onLog("Disconnected ($reason)")
        }
    }

    fun shutdown() {
        disconnect("shutdown")
        scheduler.shutdownNow()
        executor.shutdownNow()
    }
}

/**
 * Android NsdManager wrapper discovering `_bridgelink._tcp.` Linux desktops on the local Wi-Fi LAN.
 * Serializes resolveService() calls to avoid FAILURE_ALREADY_ACTIVE.
 */
class NsdDiscovery(
    context: Context,
    private val onDesktopFound: (DiscoveredDesktop) -> Unit,
    private val onDesktopLost: (String) -> Unit,
    private val onLog: (String) -> Unit,
) {
    private val nsdManager = context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val serviceType = "_bridgelink._tcp."
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private val resolveQueue = LinkedList<NsdServiceInfo>()
    private var resolving = false
    private val lock = Any()

    fun start() {
        val mgr = nsdManager ?: run {
            onLog("NsdManager unavailable on this device.")
            return
        }
        stop()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                onLog("Scanning LAN for _bridgelink._tcp. desktops...")
            }

            override fun onServiceFound(service: NsdServiceInfo) {
                enqueueResolve(service)
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                onDesktopLost(service.serviceName)
            }

            override fun onDiscoveryStopped(serviceType: String) {}

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                onLog("LAN discovery failed (code $errorCode)")
                stop()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                stop()
            }
        }
        discoveryListener = listener
        try {
            mgr.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (exc: Exception) {
            onLog("Could not start LAN scan: ${exc.message}")
            discoveryListener = null
        }
    }

    private fun enqueueResolve(service: NsdServiceInfo) {
        synchronized(lock) {
            resolveQueue.add(service)
            if (!resolving) {
                resolveNextLocked()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveNextLocked() {
        val mgr = nsdManager ?: return
        val next = resolveQueue.poll() ?: run {
            resolving = false
            return
        }
        resolving = true
        try {
            mgr.resolveService(
                next,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        synchronized(lock) { resolveNextLocked() }
                    }

                    override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                        val host = serviceInfo.host?.hostAddress ?: ""
                        val port = serviceInfo.port
                        if (host.isNotEmpty() && port > 0) {
                            onDesktopFound(DiscoveredDesktop(serviceInfo.serviceName, host, port))
                        }
                        synchronized(lock) { resolveNextLocked() }
                    }
                },
            )
        } catch (exc: Exception) {
            onLog("LAN resolve error: ${exc.message}")
            resolving = false
            resolveNextLocked()
        }
    }

    fun stop() {
        val mgr = nsdManager ?: return
        val listener = discoveryListener ?: return
        discoveryListener = null
        synchronized(lock) {
            resolveQueue.clear()
            resolving = false
        }
        try {
            mgr.stopServiceDiscovery(listener)
        } catch (_: Exception) {
        }
    }
}
