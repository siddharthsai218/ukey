package org.ukey.net

import java.io.IOException

internal data class Endpoint(val host: String, val port: Int) {
    init {
        require(host.length in 1..253 && host.matches(Regex("[A-Za-z0-9:.%_-]+")))
        require(port in 1..65535)
    }
}

/** A verified laptop can reject an invitation or token. Changing its address cannot fix that. */
internal class AuthenticationRejected(message: String) : IOException(message)

/** Try each address once per round, including when another candidate presents the wrong certificate. */
internal suspend fun <T> connectFirst(
    preferred: List<Endpoint>,
    discovered: suspend () -> List<Endpoint>,
    connect: suspend (Endpoint) -> T,
): Pair<Endpoint, T> {
    val attempted = mutableSetOf<Endpoint>()
    var lastFailure: IOException? = null
    suspend fun tryAll(addresses: List<Endpoint>): Pair<Endpoint, T>? {
        for (endpoint in addresses) {
            if (!attempted.add(endpoint)) continue
            try {
                return endpoint to connect(endpoint)
            } catch (rejected: AuthenticationRejected) {
                throw rejected
            } catch (failed: IOException) {
                lastFailure = failed
            }
        }
        return null
    }
    return tryAll(preferred) ?: tryAll(discovered())
        ?: throw lastFailure ?: IOException("Laptop unavailable on this network")
}
