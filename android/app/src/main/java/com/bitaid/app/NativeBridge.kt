package com.bitaid.app

import java.io.IOException

/**
 * Callback invoked synchronously from Rust (`bitaid_node::secrets::SecretStore`).
 * Method names and signatures are matched by `crates/bitaid-jni/src/lib.rs`.
 */
interface SecretStoreCallback {
    /**
     * Returns `null` ONLY when `name` does not exist.
     * Throws `IOException` if the file exists but cannot be read or decrypted.
     */
    @Throws(IOException::class)
    fun get(name: String): ByteArray?
    fun put(name: String, data: ByteArray): Boolean
    fun append(name: String, line: String): Boolean
}

/**
 * Callback invoked from Rust's `bitaid-events` thread with one JSON-encoded event per call.
 */
interface EventCallback {
    fun onEvent(json: String)
}

/**
 * Callback invoked from Rust during an offline map download over Tor.
 */
interface MapDownloadCallback {
    fun onProgress(downloadedBytes: Long, totalBytes: Long)
}

/**
 * Thin JNI bridge to `libbitaid_jni.so`.
 * The Tor SOCKS secret never crosses this boundary: `startRole` injects `BITAID_SOCKS` inside Rust.
 */
object NativeBridge {
    init {
        System.loadLibrary("bitaid_jni")
    }

    external fun installSecretStore(store: SecretStoreCallback): Boolean
    external fun startTor(stateDir: String, cacheDir: String): String
    external fun stopTor()
    external fun setTorDormant(soft: Boolean)
    external fun torNetworkChanged()

    /** Returns `""` on success or a refusal reason on failure. */
    external fun startRole(
        settingsJson: String,
        argsJson: String,
        listener: EventCallback,
    ): String

    external fun sendRaiseAlert(hasLoc: Boolean, lat: Double, lon: Double)
    external fun setPayoutAddress(caseId: String, address: String)
    external fun sendAccept(caseId: String)
    external fun sendDecline(caseId: String)
    external fun sendReleaseSeat(caseId: String, reason: String)
    external fun sendCoordPost(caseId: String, text: String)
    external fun sendSceneCall(caseId: String, call: String, detail: String)
    external fun sendSceneStill(
        caseId: String,
        camera: String,
        sha256: String,
        atSecs: Long,
        jpegB64: String,
    )
    external fun sendSceneVoice(
        caseId: String,
        secs: Int,
        sha256: String,
        audioB64: String,
    )
    external fun queueEvidenceSegment(
        caseId: String,
        path: String,
        camera: String,
        streamId: String,
        autoRollover: Boolean,
        sha256: String,
        startSecs: Long,
        endSecs: Long,
    )
    external fun sendAddUnitMember(caseId: String, memberDeviceKey: String, role: String)
    external fun sendCancelAlert(caseId: String, reason: String)
    external fun setAutoAccept(
        enabled: Boolean,
        maxDistanceM: Long,
        minDeposit: Long,
        minReward: Long,
        minBounty: Long,
    )
    external fun sendClaimOnScene(
        caseId: String,
        lat: Double,
        lon: Double,
        accuracyM: Float,
        atEpochSecs: Long,
    )
    external fun sendVote(
        caseId: String,
        classesJson: String,
        achieved: Boolean,
        misuse: Boolean,
    ): Boolean
    external fun sendOffDuty()
    external fun sendPosition(
        lat: Double,
        lon: Double,
        accuracyM: Float,
        atEpochSecs: Long,
        stationarySinceFix: Boolean = false,
    )
    external fun sendCallerUpdate(kind: String, body: String)
    external fun sendTwoFaSignature(caseId: String, kind: String, sigHex: String)
    external fun enrolTwoFa(
        scheme: String,
        twofaPubkey: String,
        credentialId: String,
        rpId: String,
        derivationPath: String,
        proof: String,
        coldKey: String,
    )
    external fun removeTwoFa(
        newScheme: String,
        newTwofaPubkey: String,
        newCredentialId: String,
        newRpId: String,
        newDerivationPath: String,
        enrolHeight: Int,
        auth: String,
        newProof: String,
    )
    external fun twoFaEnrolDigest(
        scheme: String,
        identityHex: String,
        twofaPubkeyHex: String,
        credentialId: String,
        rpId: String,
        derivationPath: String,
        coldKeyHex: String,
    ): String
    external fun twoFaRemoveDigest(
        identityHex: String,
        currentScheme: String,
        currentTwofaHex: String,
        currentCredentialId: String,
        currentRpId: String,
        currentDerivationPath: String,
        newScheme: String,
        newTwofaHex: String,
        newCredentialId: String,
        newRpId: String,
        newDerivationPath: String,
        enrolHeight: Int,
    ): String
    external fun btcEnrolText(
        identityHex: String,
        twofaPubkeyHex: String,
        derivationPath: String,
        coldKeyHex: String,
    ): String
    external fun btcRemoveText(
        identityHex: String,
        currentTwofaHex: String,
        derivationPath: String,
        newScheme: String,
        newTwofaHex: String,
        enrolHeight: Int,
    ): String
    external fun signerGenerateKey(secretHexOrEmpty: String): String
    external fun signerVerifyRequestJson(requestJson: String): String
    external fun signerSignRequest(secretHex: String, requestJson: String): String
    external fun signerEncodeRequestQr(requestJson: String, maxChunkChars: Int): String
    external fun signerDecodeRequestQrFrames(framesJson: String): String
    external fun signerDecodeResponseQr(framesJson: String): String
    external fun fetchFiatPrices(currency: String): String
    external fun reachCellPolygons(lat: Double, lon: Double, reachM: Long): String
    external fun derivePubkeyHex(secretHex: String): String
    external fun pairWithCore(
        peerOnion: String,
        corePubkey: String,
        phoneSecretHex: String,
        pairTokenHex: String,
    ): String
    external fun downloadOfflineMap(
        url: String,
        destPath: String,
        expectedSha256: String,
        cb: MapDownloadCallback,
    ): String
    external fun startCoreApp(configJson: String): String
    external fun stopCoreApp()
}
