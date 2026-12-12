package com.bitaid.app

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Direct CTAP2 over NFC (`IsoDep`) for YubiKey / FIDO2 security keys (Spec §B.4, PR #62).
 * Supports both `fido2-es256` (-7) and `fido2-eddsa` (-8) assertions with `clientDataHash = digest`
 * and strict User Presence (`up = true`).
 */
object NfcFido2Helper {

    private val FIDO_AID = byteArrayOf(
        0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
    )

    sealed class NfcResult {
        data class Assertion(val json: String) : NfcResult()
        data class Enrolled(
            val scheme: String,
            val coseKeyHex: String,
            val credentialIdHex: String,
            val rpId: String,
            val proofJson: String,
        ) : NfcResult()
        data class Error(val message: String) : NfcResult()
    }

    fun isNfcAvailable(activity: Activity): Boolean =
        NfcAdapter.getDefaultAdapter(activity) != null

    fun isNfcEnabled(activity: Activity): Boolean =
        NfcAdapter.getDefaultAdapter(activity)?.isEnabled == true

    fun startReaderMode(
        activity: Activity,
        onTag: (IsoDep) -> Unit,
        onError: (String) -> Unit,
    ) {
        val adapter = NfcAdapter.getDefaultAdapter(activity)
        if (adapter == null) {
            onError("No NFC hardware on this device")
            return
        }
        if (!adapter.isEnabled) {
            onError("NFC is turned off — enable NFC in Android Settings")
            return
        }
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        adapter.enableReaderMode(
            activity,
            { tag: Tag ->
                val iso = IsoDep.get(tag)
                if (iso == null) {
                    onError("Tag does not support ISO-DEP (FIDO2)")
                    return@enableReaderMode
                }
                onTag(iso)
            },
            flags,
            null,
        )
    }

    fun stopReaderMode(activity: Activity) {
        runCatching { NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity) }
    }

    fun getAssertion(
        iso: IsoDep,
        rpId: String,
        digestHex: String,
        credentialIdHexOrB64: String,
    ): NfcResult = runCatching {
        val digest = hexToBytes(digestHex)
            ?: return NfcResult.Error("Invalid 32-byte 2FA digest hex")
        iso.connect()
        iso.timeout = 5_000
        try {
            selectFidoApplet(iso)
            val req = encodeGetAssertionCbor(rpId, digest, decodeFlexible(credentialIdHexOrB64))
            val resp = transceiveCtap(iso, req)
            if (resp.isEmpty()) return NfcResult.Error("Empty CTAP2 response")
            val status = resp[0].toInt() and 0xFF
            if (status != 0x00) {
                return NfcResult.Error("CTAP2 error 0x${status.toString(16)} (touch or PIN required)")
            }
            val map = decodeCborMap(resp, 1)
            val authData = map[2] as? ByteArray
                ?: return NfcResult.Error("CTAP2 response missing authData")
            val sig = map[3] as? ByteArray
                ?: return NfcResult.Error("CTAP2 response missing signature")
            val json = JSONObject()
                .put("authenticator_data", bytesToHex(authData))
                .put("client_data_hash", bytesToHex(digest))
                .put("signature", bytesToHex(sig))
                .toString()
            NfcResult.Assertion(json)
        } finally {
            runCatching { iso.close() }
        }
    }.getOrElse { NfcResult.Error(it.message ?: "NFC FIDO2 read failed") }

    /**
     * Creates a FIDO2 credential on a YubiKey, computes the canonical `twoFaEnrolDigest` bound
     * to that newly generated COSE_Key and credential ID, and signs it via `authenticatorGetAssertion`.
     */
    fun makeCredentialAndSign(
        iso: IsoDep,
        rpId: String,
        scheme: String,
        identityHex: String,
        coldKeyHex: String,
    ): NfcResult = runCatching {
        val userId = hexToBytes(identityHex)?.take(32)?.toByteArray()
            ?: identityHex.toByteArray()
        val alg = if (scheme == "fido2-eddsa") -8 else -7
        iso.connect()
        iso.timeout = 8_000
        try {
            selectFidoApplet(iso)
            val dummyHash = MessageDigest.getInstance("SHA-256").digest("bitaid-mkcred".toByteArray())
            val mkReq = encodeMakeCredentialCbor(dummyHash, rpId, userId, alg)
            val mkResp = transceiveCtap(iso, mkReq)
            if (mkResp.isEmpty()) return NfcResult.Error("Empty CTAP2 makeCredential response")
            val status = mkResp[0].toInt() and 0xFF
            if (status != 0x00) {
                return NfcResult.Error("CTAP2 makeCredential error 0x${status.toString(16)}")
            }
            val map = decodeCborMap(mkResp, 1)
            val authData = map[2] as? ByteArray
                ?: return NfcResult.Error("makeCredential missing authData")
            // Parse attestedCredentialData from authData (flags bit 6 = 0x40 at index 32):
            // 32 (rpIdHash) + 1 (flags) + 4 (signCount) + 16 (aaguid) + 2 (credIdLen)
            if (authData.size < 55 || (authData[32].toInt() and 0x40) == 0) {
                return NfcResult.Error("FIDO2 response missing attested credential data")
            }
            val credLen = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
            if (authData.size < 55 + credLen) {
                return NfcResult.Error("Truncated credential ID in authData")
            }
            val credId = authData.copyOfRange(55, 55 + credLen)
            val coseBytes = authData.copyOfRange(55 + credLen, authData.size)
            val coseKeyHex = bytesToHex(coseBytes)
            val credIdHex = bytesToHex(credId)

            val enrolDigestHex = NativeBridge.twoFaEnrolDigest(
                scheme,
                identityHex,
                coseKeyHex,
                credIdHex,
                rpId,
                "",
                coldKeyHex,
            )
            val enrolDigest = hexToBytes(enrolDigestHex)
                ?: return NfcResult.Error("Invalid 2FA enrolment digest from native bridge")

            // Sign the enrolment digest with the newly created credential.
            val gaReq = encodeGetAssertionCbor(rpId, enrolDigest, credId)
            val gaResp = transceiveCtap(iso, gaReq)
            if (gaResp.isEmpty() || (gaResp[0].toInt() and 0xFF) != 0x00) {
                val code = gaResp.firstOrNull()?.toInt()?.and(0xFF) ?: -1
                return NfcResult.Error("Enrol assertion failed (0x${code.toString(16)})")
            }
            val gaMap = decodeCborMap(gaResp, 1)
            val gaAuth = gaMap[2] as? ByteArray
                ?: return NfcResult.Error("Enrol assertion missing authData")
            val gaSig = gaMap[3] as? ByteArray
                ?: return NfcResult.Error("Enrol assertion missing signature")
            val proofJson = JSONObject()
                .put("authenticator_data", bytesToHex(gaAuth))
                .put("client_data_hash", bytesToHex(enrolDigest))
                .put("signature", bytesToHex(gaSig))
                .toString()
            NfcResult.Enrolled(
                scheme = scheme,
                coseKeyHex = coseKeyHex,
                credentialIdHex = credIdHex,
                rpId = rpId,
                proofJson = proofJson,
            )
        } finally {
            runCatching { iso.close() }
        }
    }.getOrElse { NfcResult.Error(it.message ?: "NFC FIDO2 makeCredential failed") }

    private fun selectFidoApplet(iso: IsoDep) {
        val apdu = ByteArray(6 + FIDO_AID.size)
        apdu[0] = 0x00
        apdu[1] = 0xA4.toByte()
        apdu[2] = 0x04
        apdu[3] = 0x00
        apdu[4] = FIDO_AID.size.toByte()
        System.arraycopy(FIDO_AID, 0, apdu, 5, FIDO_AID.size)
        apdu[apdu.size - 1] = 0x00
        val resp = iso.transceive(apdu)
        checkSw9000(resp, "FIDO2 applet select")
    }

    private fun transceiveCtap(iso: IsoDep, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        if (payload.size <= 255) {
            out.write(0x80)
            out.write(0x10)
            out.write(0x00)
            out.write(0x00)
            out.write(payload.size)
            out.write(payload)
            out.write(0x00)
        } else {
            out.write(0x80)
            out.write(0x10)
            out.write(0x00)
            out.write(0x00)
            out.write(0x00)
            out.write((payload.size shr 8) and 0xFF)
            out.write(payload.size and 0xFF)
            out.write(payload)
            out.write(0x00)
            out.write(0x00)
        }
        var resp = iso.transceive(out.toByteArray())
        val acc = ByteArrayOutputStream()
        while (resp.size >= 2) {
            val sw1 = resp[resp.size - 2].toInt() and 0xFF
            val sw2 = resp[resp.size - 1].toInt() and 0xFF
            acc.write(resp, 0, resp.size - 2)
            if (sw1 == 0x90 && sw2 == 0x00) {
                return acc.toByteArray()
            } else if (sw1 == 0x61) {
                val le = if (sw2 == 0) 0 else sw2
                resp = iso.transceive(byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, le.toByte()))
            } else {
                error("NFC APDU status 0x${sw1.toString(16)}${sw2.toString(16)}")
            }
        }
        error("Truncated NFC APDU response")
    }

    private fun checkSw9000(resp: ByteArray, ctx: String) {
        if (resp.size < 2) error("$ctx failed (short response)")
        val sw1 = resp[resp.size - 2].toInt() and 0xFF
        val sw2 = resp[resp.size - 1].toInt() and 0xFF
        if (sw1 != 0x90 || sw2 != 0x00) {
            error("$ctx failed (SW=0x${sw1.toString(16)}${sw2.toString(16)})")
        }
    }

    // Minimal CBOR encoder/decoder covering CTAP2 maps (keys 1..5).
    private fun encodeGetAssertionCbor(rpId: String, cdh: ByteArray, credId: ByteArray?): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x02) // authenticatorGetAssertion
        val entries = if (credId != null && credId.isNotEmpty()) 4 else 3
        writeCborHead(out, 5, entries)
        writeCborUint(out, 1)
        writeCborText(out, rpId)
        writeCborUint(out, 2)
        writeCborBytes(out, cdh)
        if (credId != null && credId.isNotEmpty()) {
            writeCborUint(out, 3) // allowList
            writeCborHead(out, 4, 1)
            writeCborHead(out, 5, 2)
            writeCborText(out, "id"); writeCborBytes(out, credId)
            writeCborText(out, "type"); writeCborText(out, "public-key")
        }
        writeCborUint(out, 5) // options
        writeCborHead(out, 5, 1)
        writeCborText(out, "up")
        out.write(0xF5) // true
        return out.toByteArray()
    }

    private fun encodeMakeCredentialCbor(cdh: ByteArray, rpId: String, userId: ByteArray, alg: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x01) // authenticatorMakeCredential
        writeCborHead(out, 5, 4)
        writeCborUint(out, 1); writeCborBytes(out, cdh)
        writeCborUint(out, 2); writeCborHead(out, 5, 1); writeCborText(out, "id"); writeCborText(out, rpId)
        writeCborUint(out, 3); writeCborHead(out, 5, 2)
        writeCborText(out, "id"); writeCborBytes(out, userId)
        writeCborText(out, "name"); writeCborText(out, "Bitaid 2FA")
        writeCborUint(out, 4); writeCborHead(out, 4, 1)
        writeCborHead(out, 5, 2)
        writeCborText(out, "alg"); writeCborNeg(out, alg)
        writeCborText(out, "type"); writeCborText(out, "public-key")
        return out.toByteArray()
    }

    private fun writeCborUint(out: ByteArrayOutputStream, v: Int) = writeCborHead(out, 0, v)
    private fun writeCborNeg(out: ByteArrayOutputStream, v: Int) {
        if (v >= 0) writeCborHead(out, 0, v) else writeCborHead(out, 1, -1 - v)
    }
    private fun writeCborText(out: ByteArrayOutputStream, s: String) {
        val b = s.toByteArray(Charsets.UTF_8)
        writeCborHead(out, 3, b.size)
        out.write(b)
    }
    private fun writeCborBytes(out: ByteArrayOutputStream, b: ByteArray) {
        writeCborHead(out, 2, b.size)
        out.write(b)
    }
    private fun writeCborHead(out: ByteArrayOutputStream, major: Int, len: Int) {
        val m = major shl 5
        when {
            len < 24 -> out.write(m or len)
            len < 256 -> { out.write(m or 24); out.write(len) }
            else -> { out.write(m or 25); out.write((len shr 8) and 0xFF); out.write(len and 0xFF) }
        }
    }

    private fun decodeCborMap(buf: ByteArray, startPos: Int): Map<Int, Any> {
        var pos = startPos
        fun readLen(add: Int): Int = when {
            add < 24 -> add
            add == 24 -> buf[pos++].toInt() and 0xFF
            add == 25 -> {
                val v = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                pos += 2; v
            }
            else -> error("Unsupported CBOR length")
        }
        fun skip(): Any {
            val h = buf[pos++].toInt() and 0xFF
            val maj = h ushr 5
            val add = h and 0x1F
            return when (maj) {
                0 -> readLen(add)
                1 -> -1 - readLen(add)
                2 -> { val n = readLen(add); val b = buf.copyOfRange(pos, pos + n); pos += n; b }
                3 -> { val n = readLen(add); val s = String(buf, pos, n, Charsets.UTF_8); pos += n; s }
                4 -> { val n = readLen(add); val l = mutableListOf<Any>(); repeat(n) { l.add(skip()) }; l }
                5 -> { val n = readLen(add); val m = mutableMapOf<Any, Any>(); repeat(n) { m[skip()] = skip() }; m }
                7 -> add
                else -> error("Unsupported CBOR major $maj")
            }
        }
        val root = skip() as? Map<*, *> ?: emptyMap<Any, Any>()
        val res = mutableMapOf<Int, Any>()
        for ((k, v) in root) {
            if (k is Int && v != null) res[k] = v
        }
        return res
    }

    private fun decodeFlexible(s: String): ByteArray? {
        val t = s.trim()
        if (t.isEmpty()) return null
        hexToBytes(t)?.let { return it }
        return runCatching {
            android.util.Base64.decode(t, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        }.getOrNull()
    }

    private fun hexToBytes(s: String): ByteArray? {
        val t = s.trim()
        if (t.isEmpty() || t.length % 2 != 0 || !t.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        return ByteArray(t.length / 2) { i ->
            ((Character.digit(t[i * 2], 16) shl 4) or Character.digit(t[i * 2 + 1], 16)).toByte()
        }
    }

    private fun bytesToHex(b: ByteArray): String =
        b.joinToString("") { "%02x".format(it) }
}
