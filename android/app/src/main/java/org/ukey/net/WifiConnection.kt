package org.ukey.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.io.Closeable

/** Observe Wi-Fi even when Android prefers mobile data for Internet access. */
internal class WifiConnection(context: Context, private val onChange: (lost: Boolean) -> Unit) : Closeable {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    @Volatile var network: Network? = null
        private set
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(available: Network) {
            val previous = network
            network = available
            onChange(previous != null && previous != available)
        }
        override fun onLost(lost: Network) {
            if (network == lost) {
                network = null
                onChange(true)
            }
        }
    }
    private var registered = false

    fun start() {
        val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        try {
            manager.registerNetworkCallback(request, callback)
            registered = true
        } catch (_: SecurityException) {
            // Route through the system default and use the timed retry.
        }
    }

    override fun close() {
        if (registered) {
            manager.unregisterNetworkCallback(callback)
            registered = false
        }
    }
}
