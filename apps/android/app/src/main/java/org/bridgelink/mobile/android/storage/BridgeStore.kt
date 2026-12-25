package org.bridgelink.mobile.android.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.bridgelink.mobile.android.crypto.BridgeCrypto
import org.bridgelink.mobile.android.crypto.DeviceIdentityKeys
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class TrustedPeer(
    val deviceId: String,
    val name: String,
    val os: String,
    val spkiB64: String,
    val lastHost: String,
    val lastPort: Int,
) {
    fun spkiDer(): ByteArray = BridgeCrypto.b64d(spkiB64)

    fun toJson(): JSONObject = JSONObject().apply {
        put("device_id", deviceId)
        put("name", name)
        put("os", os)
        put("spki_b64", spkiB64)
        put("last_host", lastHost)
        put("last_port", lastPort)
    }

    companion object {
        fun fromJson(obj: JSONObject): TrustedPeer = TrustedPeer(
            deviceId = obj.getString("device_id"),
            name = obj.optString("name", "Desktop"),
            os = obj.optString("os", "linux"),
            spkiB64 = obj.getString("spki_b64"),
            lastHost = obj.optString("last_host", ""),
            lastPort = obj.optInt("last_port", 47210),
        )
    }
}

/**
 * Hardware-backed Android Keystore AES-256-GCM encrypted store persisted in a private 0600 file
 * inside app-internal storage. Zero external dependencies.
 */
class BridgeStore(context: Context) {
    private val storeFile = File(context.filesDir, "bridgelink_store.enc")
    private val lock = Any()
    private val keyAlias = "bridgelink_master_key_v1"

    private var cachedRoot: JSONObject? = null
    @Volatile
    private var readOnlyFallback: Boolean = false
    @Volatile
    var storeLoadError: String? = null
        private set

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(keyAlias, null)
        if (existing is SecretKey) return existing
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        kg.init(spec)
        return kg.generateKey()
    }

    private fun encryptAndWrite(root: JSONObject) {
        if (readOnlyFallback) {
            throw IllegalStateException("Store is locked read-only to preserve unreadable encrypted data: ${storeLoadError ?: "decrypt_failed"}")
        }
        val key = getOrCreateMasterKey()
        val plaintext = root.toString().toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)

        val out = ByteBuffer.allocate(4 + iv.size + ct.size).order(ByteOrder.BIG_ENDIAN)
        out.putInt(iv.size)
        out.put(iv)
        out.put(ct)

        val tmp = File(storeFile.parentFile, "${storeFile.name}.tmp")
        tmp.writeBytes(out.array())
        tmp.setReadable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(false, false)
        tmp.setWritable(true, true)
        if (!tmp.renameTo(storeFile)) {
            storeFile.writeBytes(out.array())
            tmp.delete()
        }
        storeFile.setReadable(false, false)
        storeFile.setReadable(true, true)
        storeFile.setWritable(false, false)
        storeFile.setWritable(true, true)
    }

    private fun readAndDecrypt(): JSONObject {
        cachedRoot?.let { return it }
        if (!storeFile.exists()) {
            return JSONObject().also { cachedRoot = it }
        }
        return try {
            val raw = storeFile.readBytes()
            val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
            val ivLen = buf.int
            if (ivLen !in 12..32 || raw.size < 4 + ivLen + 16) {
                throw IllegalStateException("Corrupt encrypted store header")
            }
            val iv = ByteArray(ivLen).also { buf.get(it) }
            val ct = ByteArray(buf.remaining()).also { buf.get(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
            val json = String(cipher.doFinal(ct), Charsets.UTF_8)
            JSONObject(json).also { cachedRoot = it }
        } catch (exc: Exception) {
            // Preserve the existing encrypted file intact; switch to read-only in-memory fallback
            // so a transient Keystore or corruption error never silently wipes user keys/peers.
            readOnlyFallback = true
            storeLoadError = exc.message ?: exc.javaClass.simpleName
            JSONObject().also { cachedRoot = it }
        }
    }

    private fun persist(root: JSONObject) {
        if (readOnlyFallback) {
            // Keep existing encrypted file untouched and do not claim persistence succeeded.
            cachedRoot = root
            return
        }
        cachedRoot = root
        encryptAndWrite(root)
    }

    fun getOrCreateIdentity(): DeviceIdentityKeys = synchronized(lock) {
        val root = readAndDecrypt()
        val privB64 = root.optString("identity_pkcs8_b64", "")
        val pubB64 = root.optString("identity_spki_b64", "")
        if (privB64.isNotEmpty()) {
            return try {
                DeviceIdentityKeys.fromPkcs8Der(
                    BridgeCrypto.b64d(privB64),
                    if (pubB64.isNotEmpty()) BridgeCrypto.b64d(pubB64) else null,
                )
            } catch (_: Exception) {
                generateAndSaveIdentity(root)
            }
        }
        generateAndSaveIdentity(root)
    }

    private fun generateAndSaveIdentity(root: JSONObject): DeviceIdentityKeys {
        val keys = DeviceIdentityKeys.generate()
        root.put("identity_pkcs8_b64", BridgeCrypto.b64e(keys.toPkcs8Der()))
        root.put("identity_spki_b64", keys.publicSpkiB64())
        persist(root)
        return keys
    }

    fun upsertPeer(peer: TrustedPeer) = synchronized(lock) {
        val root = readAndDecrypt()
        val peers = root.optJSONObject("peers") ?: JSONObject().also { root.put("peers", it) }
        peers.put(peer.deviceId, peer.toJson())
        persist(root)
    }

    fun getPeer(deviceId: String): TrustedPeer? = synchronized(lock) {
        val peers = readAndDecrypt().optJSONObject("peers") ?: return null
        val obj = peers.optJSONObject(deviceId) ?: return null
        TrustedPeer.fromJson(obj)
    }

    fun getPeerSpki(deviceId: String): ByteArray? = getPeer(deviceId)?.spkiDer()

    fun listPeers(): List<TrustedPeer> = synchronized(lock) {
        val peers = readAndDecrypt().optJSONObject("peers") ?: return emptyList()
        val out = mutableListOf<TrustedPeer>()
        val keys = peers.keys()
        while (keys.hasNext()) {
            val obj = peers.optJSONObject(keys.next()) ?: continue
            out.add(TrustedPeer.fromJson(obj))
        }
        out
    }

    fun getPrimaryPeer(): TrustedPeer? = listPeers().firstOrNull()

    fun removePeer(deviceId: String) = synchronized(lock) {
        val root = readAndDecrypt()
        val peers = root.optJSONObject("peers")
        peers?.remove(deviceId)
        val history = root.optJSONObject("history")
        history?.remove(deviceId)
        if (history == null || history.length() == 0) {
            root.remove("last_notifications")
            root.remove("last_clipboard")
        }
        persist(root)
    }

    fun setConsentFlag(key: String, enabled: Boolean) = synchronized(lock) {
        val root = readAndDecrypt()
        val flags = root.optJSONObject("consent") ?: JSONObject().also { root.put("consent", it) }
        flags.put(key, enabled)
        persist(root)
    }

    fun getConsentFlag(key: String, default: Boolean = true): Boolean = synchronized(lock) {
        val flags = readAndDecrypt().optJSONObject("consent") ?: return default
        flags.optBoolean(key, default)
    }

    fun recordNotification(title: String, body: String, appName: String, tsMs: Long) = synchronized(lock) {
        val root = readAndDecrypt()
        val arr = root.optJSONArray("last_notifications") ?: JSONArray()
        val next = JSONArray()
        next.put(
            JSONObject().apply {
                put("title", title.take(120))
                put("body", body.take(240))
                put("app", appName.take(64))
                put("ts", tsMs)
            },
        )
        for (i in 0 until minOf(arr.length(), 19)) {
            next.put(arr.get(i))
        }
        root.put("last_notifications", next)
        persist(root)
    }

    fun recordClipboard(text: String, tsMs: Long) = synchronized(lock) {
        val root = readAndDecrypt()
        val arr = root.optJSONArray("last_clipboard") ?: JSONArray()
        val next = JSONArray()
        next.put(
            JSONObject().apply {
                put("text", text.take(512))
                put("ts", tsMs)
            },
        )
        for (i in 0 until minOf(arr.length(), 19)) {
            next.put(arr.get(i))
        }
        root.put("last_clipboard", next)
        persist(root)
    }
}
