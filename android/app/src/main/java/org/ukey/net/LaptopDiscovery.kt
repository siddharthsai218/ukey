package org.ukey.net

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

/** DNS-SD TXT records filter candidates. Only a successful pinned TLS handshake establishes identity. */
internal class LaptopDiscovery(context: Context) {
    private val nsd = context.getSystemService(NsdManager::class.java)

    @Suppress("DEPRECATION") // Serialized resolveService also supports our API 29 devices.
    suspend fun candidates(fingerprint: String): List<Endpoint> {
        val found = Channel<NsdServiceInfo>(32)
        val listener = object : NsdManager.DiscoveryListener {
            override fun onServiceFound(info: NsdServiceInfo) { found.trySend(info) }
            override fun onServiceLost(info: NsdServiceInfo) = Unit
            override fun onDiscoveryStarted(type: String) = Unit
            override fun onStartDiscoveryFailed(type: String, code: Int) { found.close() }
            override fun onDiscoveryStopped(type: String) { found.close() }
            override fun onStopDiscoveryFailed(type: String, code: Int) { found.close() }
        }
        val endpoints = linkedSetOf<Endpoint>()
        try {
            nsd.discoverServices(TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            withTimeoutOrNull(2200L) {
                for (info in found) {
                    val result = resolve(info) ?: continue
                    if (result.attributes["fp"]?.toString(Charsets.US_ASCII) != fingerprint) continue
                    if (result.port !in 1..65535) continue
                    val addresses = if (Build.VERSION.SDK_INT >= 34) result.hostAddresses else listOfNotNull(result.host)
                    for (address in addresses) {
                        if (address.isLoopbackAddress || address.isMulticastAddress || address.isAnyLocalAddress) continue
                        address.hostAddress?.let { host ->
                            runCatching { Endpoint(host, result.port) }.getOrNull()?.let(endpoints::add)
                        }
                    }
                }
            }
        } catch (_: SecurityException) {
            // Manual addresses and the explicitly selected USB tunnel remain usable.
        } catch (_: IllegalArgumentException) {
            // Discovery is unavailable on this network or platform configuration.
        } finally {
            runCatching { nsd.stopServiceDiscovery(listener) }
            found.cancel()
        }
        return endpoints.toList()
    }

    @Suppress("DEPRECATION")
    private suspend fun resolve(info: NsdServiceInfo): NsdServiceInfo? =
        suspendCancellableCoroutine { continuation ->
            val listener = object : NsdManager.ResolveListener {
                override fun onServiceResolved(result: NsdServiceInfo) {
                    if (continuation.isActive) continuation.resume(result)
                }
                override fun onResolveFailed(service: NsdServiceInfo, errorCode: Int) {
                    if (continuation.isActive) continuation.resume(null)
                }
            }
            nsd.resolveService(info, listener)
            if (Build.VERSION.SDK_INT >= 34) continuation.invokeOnCancellation {
                runCatching { nsd.stopServiceResolution(listener) }
            }
        }

    companion object { private const val TYPE = "_ukey._tcp." }
}
