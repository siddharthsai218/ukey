package org.ukey

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.content.ContextCompat

/** Resume an enabled pairing after user unlock. Force-stopped apps resume when opened. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = context.getSharedPreferences(UKeyService.PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(UKeyService.KEY_ENABLED, false) || TrustedLaptop(context).laptop == null) return
        try {
            ContextCompat.startForegroundService(context, Intent(context, UKeyService::class.java))
        } catch (_: IllegalStateException) {
            Log.i("uKey", "Open uKey to resume the paired connection after reboot.")
        } catch (_: SecurityException) {
            Log.i("uKey", "Open uKey to restore connected-device service permissions.")
        }
    }
}
