package org.bridgelink.mobile.android.crypto

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform cryptography matching BridgeLink core/bridgelink_core/crypto.py byte-for-byte.
 * Uses secp256r1 (P-256), X.509 SPKI public keys, PKCS#8 private keys, RFC 5869 HKDF-SHA256,
 * and AES-256-GCM.
 */
object BridgeCrypto {
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val NONCE_BYTES = 12
    private val secureRandom = SecureRandom()

    fun b64e(data: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    fun b64d(text: String): ByteArray =
        Base64.getUrlDecoder().decode(text.trim())

    fun randomBytes(length: Int): ByteArray =
        ByteArray(length).also { secureRandom.nextBytes(it) }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean =
        MessageDigest.isEqual(a, b)

    /** RFC 5869 HKDF-SHA256. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val okm = ByteArray(length)
        var offset = 0
        var t = ByteArray(0)
        var counter = 1
        while (offset < length) {
            val input = ByteArray(t.size + info.size + 1)
            System.arraycopy(t, 0, input, 0, t.size)
            System.arraycopy(info, 0, input, t.size, info.size)
            input[t.size + info.size] = counter.toByte()
            t = hmacSha256(prk, input)
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, copyLen)
            offset += copyLen
            counter += 1
        }
        return okm
    }

    /** Deterministic lowercase hyphenated UUID derived from SHA-256(SPKI)[0..15]. */
    fun computeDeviceId(spkiDer: ByteArray): String {
        val digest = sha256(spkiDer)
        val buf = ByteBuffer.wrap(digest, 0, 16).order(ByteOrder.BIG_ENDIAN)
        val msb = buf.long
        val lsb = buf.long
        return UUID(msb, lsb).toString().lowercase(Locale.US)
    }

    /** Unsigned byte-lexicographic comparator matching Python bytes sorting. */
    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val av = a[i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av - bv
        }
        return a.size - b.size
    }

    /** Symmetric 6-digit Short Authentication String (order-independent). */
    fun computeSasCode(sharedSecret: ByteArray, pubADer: ByteArray, pubBDer: ByteArray): String {
        val (first, second) = if (compareUnsigned(pubADer, pubBDer) <= 0) {
            pubADer to pubBDer
        } else {
            pubBDer to pubADer
        }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(sharedSecret)
        md.update(first)
        md.update(second)
        val h = md.digest()
        val val32 = ((h[0].toLong() and 0xFF) shl 24) or
            ((h[1].toLong() and 0xFF) shl 16) or
            ((h[2].toLong() and 0xFF) shl 8) or
            (h[3].toLong() and 0xFF)
        return String.format(Locale.US, "%06d", val32 % 1_000_000L)
    }

    /** Pack random 12B nonce + AES-256-GCM ciphertext+tag. */
    fun sealBlob(key: ByteArray, plaintext: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key" }
        val nonce = randomBytes(NONCE_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        return ByteArray(nonce.size + ct.size).also { out ->
            System.arraycopy(nonce, 0, out, 0, nonce.size)
            System.arraycopy(ct, 0, out, nonce.size, ct.size)
        }
    }

    /** Unpack 12B nonce + AES-256-GCM ciphertext+tag. */
    fun openBlob(key: ByteArray, blob: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key" }
        require(blob.size >= NONCE_BYTES + GCM_TAG_BYTES) { "Encrypted blob too short" }
        val nonce = blob.copyOfRange(0, NONCE_BYTES)
        val ct = blob.copyOfRange(NONCE_BYTES, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    internal fun p256Params(): ECParameterSpec {
        val ap = AlgorithmParameters.getInstance("EC")
        ap.init(ECGenParameterSpec("secp256r1"))
        return ap.getParameterSpec(ECParameterSpec::class.java)
    }

    internal fun ecPointAdd(p: ECPoint, q: ECPoint, spec: ECParameterSpec): ECPoint {
        if (p == ECPoint.POINT_INFINITY) return q
        if (q == ECPoint.POINT_INFINITY) return p
        val field = spec.curve.field as java.security.spec.ECFieldFp
        val mod = field.p
        val px = p.affineX
        val py = p.affineY
        val qx = q.affineX
        val qy = q.affineY
        if (px == qx) {
            if (py != qy || py.signum() == 0) return ECPoint.POINT_INFINITY
            val num = px.multiply(px).multiply(BigInteger.valueOf(3)).add(spec.curve.a).mod(mod)
            val den = py.shiftLeft(1).mod(mod).modInverse(mod)
            val slope = num.multiply(den).mod(mod)
            val rx = slope.multiply(slope).subtract(px.shiftLeft(1)).mod(mod)
            val ry = slope.multiply(px.subtract(rx)).subtract(py).mod(mod)
            return ECPoint(rx, ry)
        }
        val num = qy.subtract(py).mod(mod)
        val den = qx.subtract(px).mod(mod).modInverse(mod)
        val slope = num.multiply(den).mod(mod)
        val rx = slope.multiply(slope).subtract(px).subtract(qx).mod(mod)
        val ry = slope.multiply(px.subtract(rx)).subtract(py).mod(mod)
        return ECPoint(rx, ry)
    }

    internal fun ecScalarMultiply(k: BigInteger, point: ECPoint, spec: ECParameterSpec): ECPoint {
        var result = ECPoint.POINT_INFINITY
        var addend = point
        var scalar = k.mod(spec.order)
        while (scalar.signum() > 0) {
            if (scalar.testBit(0)) {
                result = ecPointAdd(result, addend, spec)
            }
            addend = ecPointAdd(addend, addend, spec)
            scalar = scalar.shiftRight(1)
        }
        return result
    }
}

/**
 * EC P-256 (secp256r1) device identity or ephemeral keypair.
 */
class DeviceIdentityKeys(
    val privateKey: ECPrivateKey,
    val publicKey: ECPublicKey,
) {
    val deviceId: String by lazy { BridgeCrypto.computeDeviceId(publicSpkiDer()) }

    fun toPkcs8Der(): ByteArray = privateKey.encoded

    fun publicSpkiDer(): ByteArray = publicKey.encoded

    fun publicSpkiB64(): String = BridgeCrypto.b64e(publicSpkiDer())

    fun sign(data: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(data)
        return sig.sign()
    }

    fun deriveSharedSecret(peerSpkiDer: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("EC")
        val peerPub = kf.generatePublic(X509EncodedKeySpec(peerSpkiDer))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(peerPub, true)
        return agreement.generateSecret()
    }

    companion object {
        fun generate(): DeviceIdentityKeys {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val kp: KeyPair = kpg.generateKeyPair()
            return DeviceIdentityKeys(kp.private as ECPrivateKey, kp.public as ECPublicKey)
        }

        fun fromPkcs8Der(pkcs8Der: ByteArray, spkiDer: ByteArray? = null): DeviceIdentityKeys {
            val kf = KeyFactory.getInstance("EC")
            val priv = kf.generatePrivate(PKCS8EncodedKeySpec(pkcs8Der)) as ECPrivateKey
            val pub = if (spkiDer != null) {
                kf.generatePublic(X509EncodedKeySpec(spkiDer)) as ECPublicKey
            } else {
                val spec = BridgeCrypto.p256Params()
                val point = BridgeCrypto.ecScalarMultiply(priv.s, spec.generator, spec)
                kf.generatePublic(ECPublicKeySpec(point, spec)) as ECPublicKey
            }
            return DeviceIdentityKeys(priv, pub)
        }

        fun verifySignature(peerSpkiDer: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
            return try {
                val kf = KeyFactory.getInstance("EC")
                val pub = kf.generatePublic(X509EncodedKeySpec(peerSpkiDer))
                val sig = Signature.getInstance("SHA256withECDSA")
                sig.initVerify(pub)
                sig.update(data)
                sig.verify(signature)
            } catch (_: Exception) {
                false
            }
        }
    }
}

/**
 * Directional AES-256-GCM AEAD stream cipher with monotonic 64-bit counters and strict anti-replay.
 * Nonce layout: 4-byte prefix ("BLNK") + 8-byte big-endian sequence counter.
 * Packet layout: 8-byte big-endian sequence counter + ciphertext + 16-byte GCM tag.
 */
class SessionCipher(
    sendKey: ByteArray,
    recvKey: ByteArray,
    private val saltPrefix: ByteArray = "BLNK".toByteArray(Charsets.US_ASCII),
) {
    private val sendSecret: SecretKeySpec
    private val recvSecret: SecretKeySpec
    private val sendLock = Any()
    private val recvLock = Any()
    private var sendSeq: Long = 0L
    private var hasRecvSeq: Boolean = false
    private var recvSeqMax: Long = 0L

    init {
        require(sendKey.size == 32 && recvKey.size == 32) { "Session keys must be 32 bytes" }
        require(saltPrefix.size == 4) { "saltPrefix must be 4 bytes" }
        sendSecret = SecretKeySpec(sendKey, "AES")
        recvSecret = SecretKeySpec(recvKey, "AES")
    }

    private fun makeNonce(seq: Long): ByteArray {
        val nonce = ByteArray(12)
        System.arraycopy(saltPrefix, 0, nonce, 0, 4)
        ByteBuffer.wrap(nonce, 4, 8).order(ByteOrder.BIG_ENDIAN).putLong(seq)
        return nonce
    }

    fun seal(plaintext: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        val seq: Long
        synchronized(sendLock) {
            seq = sendSeq
            sendSeq += 1L
        }
        val nonce = makeNonce(seq)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, sendSecret, GCMParameterSpec(128, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        val packet = ByteArray(8 + ct.size)
        ByteBuffer.wrap(packet, 0, 8).order(ByteOrder.BIG_ENDIAN).putLong(seq)
        System.arraycopy(ct, 0, packet, 8, ct.size)
        return packet
    }

    fun open(packet: ByteArray, aad: ByteArray = ByteArray(0)): ByteArray {
        require(packet.size >= 8 + 16) { "Encrypted packet too short" }
        val seq = ByteBuffer.wrap(packet, 0, 8).order(ByteOrder.BIG_ENDIAN).long
        synchronized(recvLock) {
            if (hasRecvSeq && seq.toULong() <= recvSeqMax.toULong()) {
                throw SecurityException("Replayed or out-of-order sequence number: $seq")
            }
        }
        val nonce = makeNonce(seq)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, recvSecret, GCMParameterSpec(128, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val plaintext = cipher.doFinal(packet, 8, packet.size - 8)
        synchronized(recvLock) {
            if (!hasRecvSeq || seq.toULong() > recvSeqMax.toULong()) {
                recvSeqMax = seq
                hasRecvSeq = true
            }
        }
        return plaintext
    }

    companion object {
        fun fromHandshake(
            sharedSecret: ByteArray,
            salt: ByteArray,
            isInitiator: Boolean,
            infoPrefix: String = "bridgelink-v1",
        ): SessionCipher {
            val prefixBytes = infoPrefix.toByteArray(Charsets.UTF_8)
            val c2s = BridgeCrypto.hkdfSha256(sharedSecret, salt, prefixBytes + ":c2s".toByteArray(Charsets.UTF_8), 32)
            val s2c = BridgeCrypto.hkdfSha256(sharedSecret, salt, prefixBytes + ":s2c".toByteArray(Charsets.UTF_8), 32)
            return if (isInitiator) {
                SessionCipher(sendKey = c2s, recvKey = s2c)
            } else {
                SessionCipher(sendKey = s2c, recvKey = c2s)
            }
        }
    }
}
