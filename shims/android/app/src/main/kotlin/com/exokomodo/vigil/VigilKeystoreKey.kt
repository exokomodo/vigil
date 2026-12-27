// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** The device key in the Android Keystore, which offers Ed25519 from Android 13 on and never gives a key out. */
internal object VigilKeystoreKey : VigilDeviceKey {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "vigil_device_key"

    @Synchronized
    override fun createIfMissing(): String {
        val existing = keyStore().getCertificate(ALIAS)?.publicKey
        return ed25519PublicKeyB64(existing ?: create())
    }

    override fun sign(message: ByteArray): ByteArray {
        // A new key would not be the one that the server knows, so none is made here.
        val key = keyStore().getKey(ALIAS, null) as? PrivateKey
            ?: throw GeneralSecurityException("the device key is gone")
        return Signature.getInstance("Ed25519").run {
            initSign(key)
            update(message)
            sign()
        }
    }

    /** Delete the key, for a phone on which Vigil has ended. */
    @Synchronized
    fun delete() = keyStore().deleteEntry(ALIAS)

    private fun create(): PublicKey =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
            initialize(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                    .setDigests(KeyProperties.DIGEST_NONE)
                    .build(),
            )
            generateKeyPair().public
        }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}

/** The 32 bytes of an Ed25519 public key, in unpadded base64url. They follow a fixed header of 12 bytes. */
internal fun ed25519PublicKeyB64(key: PublicKey): String {
    val encoded = key.encoded
    if (encoded.size != 44 || !encoded.copyOf(12).contentEquals(ED25519_KEY_HEADER)) {
        throw GeneralSecurityException("not an Ed25519 key")
    }
    return Base64.getUrlEncoder().withoutPadding().encodeToString(encoded.copyOfRange(12, 44))
}

private val ED25519_KEY_HEADER =
    byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
