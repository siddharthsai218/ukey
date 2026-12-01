package org.ukey

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** All secret-bearing fields are encrypted together with an app-specific Android Keystore key. */
class TrustedLaptop(context: Context) {
    private val prefs = context.getSharedPreferences("trusted_laptop_v1", Context.MODE_PRIVATE)

    val laptop: Laptop?
        get() = prefs.getString("fp", null)?.let { fp ->
            Laptop(prefs.getString("host", "")!!, prefs.getInt("port", 8443), fp, prefs.getString("name", "")!!)
        }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY, null) as? SecretKey)?.let { return it }
        check(create) { "Pairing key unavailable. Forget this laptop and pair again." }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }

    fun save(peer: Laptop, token: String) {
        require(token.isNotBlank() && token.length <= 256)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true))
        cipher.updateAAD(peer.fingerprint.toByteArray())
        val sealed = cipher.iv + cipher.doFinal(token.toByteArray())
        check(prefs.edit().putString("fp", peer.fingerprint).putString("host", peer.host)
            .putInt("port", peer.port).putString("name", peer.name)
            .putString("token", Base64.encodeToString(sealed, Base64.NO_WRAP)).commit())
    }

    fun token(peer: Laptop): String? {
        if (laptop?.fingerprint != peer.fingerprint) return null
        val sealed = Base64.decode(prefs.getString("token", null) ?: return null, Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, sealed.copyOf(12)))
        cipher.updateAAD(peer.fingerprint.toByteArray())
        return cipher.doFinal(sealed, 12, sealed.size - 12).toString(Charsets.UTF_8)
    }

    fun forget() {
        check(prefs.edit().clear().commit())
    }

    private companion object { const val KEY = "ukey_laptop_token_v1" }
}
