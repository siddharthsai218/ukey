package org.ukey

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import org.ukey.crypto.CredentialException
import org.ukey.crypto.Ceremony
import org.ukey.crypto.Hex
import org.ukey.crypto.KeystoreManager
import org.ukey.net.Endpoint
import org.ukey.net.DaemonClient
import org.ukey.net.JsonWire

/** Keeps the paired TLS connection active and routes requests to the biometric approval UI. */
class UKeyService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var keystore: KeystoreManager

    @Volatile
    private var connectionJob: Job? = null

    @Volatile
    private var client: DaemonClient? = null

    private var currentHost = DEFAULT_HOST
    private var currentPort = DEFAULT_PORT
    private val trust by lazy { TrustedLaptop(this) }
    @Volatile private var generation = 0L
    private var currentPeer: Laptop? = null
    private var currentOverride: Endpoint? = null
    private var currentUsb = false

    override fun onCreate() {
        super.onCreate()
        prefs().edit().remove(KEY_DEVICE_TOKEN).remove(KEY_PAIRING_PIN).apply()
        keystore = KeystoreManager(applicationContext)
        keystore.cleanInterruptedEnrollments()
        createNotificationChannels()
        startForegroundInternal(
            ConnectionSnapshot(
                phase = ConnectionPhase.DISCONNECTED,
                host = currentHost,
                port = currentPort,
                detail = "Starting bridge",
            ),
        )

        serviceScope.launch {
            BridgeState.connection.collect { snapshot ->
                updateStatusNotification(snapshot)
            }
        }
        serviceScope.launch {
            BridgeState.pending.collect { challenge ->
                if (challenge == null) {
                    cancelAuthNotification()
                } else if (!BridgeState.isUiResumed) {
                    showAuthNotification()
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_FORGET, ACTION_STOP -> {
                synchronized(this) {
                    generation++
                    if (intent?.action == ACTION_FORGET) trust.forget()
                }
                prefs().edit().putBoolean(KEY_ENABLED, false).apply()
                shutDown()
                return START_NOT_STICKY
            }

            ACTION_CONNECT -> {
                val raw = intent.getStringExtra(EXTRA_INVITATION)
                val invitation = raw?.let { runCatching { Invitation.parse(it) }.getOrNull() }
                val peer = invitation?.laptop ?: trust.laptop
                if (peer == null || (raw != null && invitation == null)) {
                    shutDown()
                    return START_NOT_STICKY
                }
                prefs().edit().putBoolean(KEY_ENABLED, true).apply()
                val usb = intent.getBooleanExtra(EXTRA_USB, false)
                val manual = if (!usb && intent.hasExtra(EXTRA_ENDPOINT_HOST)) {
                    runCatching {
                        Endpoint(intent.getStringExtra(EXTRA_ENDPOINT_HOST).orEmpty().trim(),
                            intent.getIntExtra(EXTRA_ENDPOINT_PORT, peer.port))
                    }.getOrElse {
                        BridgeState.setConnection(ConnectionSnapshot(detail = "Enter a valid laptop address and port."))
                        return START_NOT_STICKY
                    }
                } else null
                connect(peer, invitation?.secret, usb, manual)
            }

            else -> {
                val peer = trust.laptop
                if (peer == null || !prefs().getBoolean(KEY_ENABLED, false)) {
                    shutDown()
                    return START_NOT_STICKY
                }
                connect(peer, null, prefs().getBoolean(KEY_USB, false),
                    readEndpoint(peer, KEY_ENDPOINT_HOST, KEY_ENDPOINT_PORT))
            }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        generation++
        connectionJob?.cancel()
        client?.close()
        client = null
        BridgeState.cancelPending("service_destroyed")
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun readEndpoint(peer: Laptop, hostKey: String, portKey: String): Endpoint? {
        val p = prefs()
        if (p.getString("${hostKey}_fp", null) != peer.fingerprint) return null
        return p.getString(hostKey, null)?.let { host ->
            runCatching { Endpoint(host, p.getInt(portKey, peer.port)) }.getOrNull()
        }
    }

    private fun connect(peer: Laptop, secret: String?, usb: Boolean, manual: Endpoint?) {
        val seed = if (usb) Endpoint(DEFAULT_HOST, peer.port) else manual ?: Endpoint(peer.host, peer.port)
        val host = seed.host
        val port = seed.port
        prefs().edit().putBoolean(KEY_USB, usb)
            .putString(KEY_ENDPOINT_HOST, manual?.host)
            .putString("${KEY_ENDPOINT_HOST}_fp", peer.fingerprint)
            .putInt(KEY_ENDPOINT_PORT, manual?.port ?: peer.port).apply()
        if (secret == null && currentPeer == peer && currentUsb == usb &&
            currentOverride == manual && connectionJob?.isActive == true) return

        val previousJob = connectionJob
        previousJob?.cancel()
        connectionJob = null
        client?.close()
        client = null
        BridgeState.cancelPending("connection_restarted")

        currentPeer = peer
        currentUsb = usb
        currentOverride = manual
        val session = ++generation
        currentHost = host
        currentPort = port
        var inviteSecret = secret
        val newClient = DaemonClient(
            context = applicationContext,
            seed = seed,
            lastVerified = readEndpoint(peer, KEY_LAST_HOST, KEY_LAST_PORT),
            discover = !usb && manual == null,
            usb = usb,
            fingerprint = peer.fingerprint,
            deviceTokenProvider = { if (session == generation && inviteSecret == null) trust.token(peer) else null },
            pairingPinProvider = { inviteSecret.takeIf { session == generation } },
            onTokenReceived = { token ->
                synchronized(this) {
                    check(session == generation)
                    trust.save(peer, token)
                    inviteSecret = null
                }
            },
            onAuthFailed = { error ->
                if (session == generation && error == "unauthorized") {
                    BridgeState.setConnection(ConnectionSnapshot(host = host, port = port, detail = "Laptop revoked this phone. Pair again."))
                }
            },
            onVerifiedEndpoint = { endpoint ->
                if (session == generation && !usb) {
                    prefs().edit().putString(KEY_LAST_HOST, endpoint.host)
                        .putInt(KEY_LAST_PORT, endpoint.port)
                        .putString("${KEY_LAST_HOST}_fp", peer.fingerprint).apply()
                }
            },
            onMessage = { message, wire ->
                if (session == generation) handleMessage(message, wire)
            },
        )
        client = newClient
        connectionJob = serviceScope.launch {
            try {
                previousJob?.join()
                newClient.run()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (exc: Exception) {
                Log.w(TAG, "bridge loop stopped", exc)
                BridgeState.setConnection(
                    ConnectionSnapshot(
                        phase = ConnectionPhase.DISCONNECTED,
                        host = host,
                        port = port,
                        detail = exc.message ?: exc.javaClass.simpleName,
                    ),
                )
            }
        }
    }

    private suspend fun handleMessage(raw: String, wire: JsonWire) {
        val parsedId = Protocol.extractId(raw)
        val request = try {
            Protocol.parse(raw)
        } catch (exc: Exception) {
            Log.w(TAG, "rejected request: ${exc.message}")
            sendSafely(wire, Protocol.errorResponse(parsedId, Protocol.describeError(exc)))
            return
        }

        var newInfo: org.ukey.crypto.CredentialInfo? = null
        val label = when {
            request.action == "make_credential" -> "Register key"
            request.rpId.startsWith("ssh:") -> "SSH authentication"
            else -> "Sign in"
        }
        try {
            requireStrongBiometric()
            val challenge = requireNotNull(request.clientHash)
            val enrolling = request.action == "make_credential"
            val info = if (enrolling) keystore.createCredential(request.rpId) else null
            newInfo = info
            val id = info?.credId ?: requireNotNull(request.credId)
            val digest = if (info != null) {
                Ceremony.digest(Ceremony.enrollment(request.rpId, requireNotNull(request.counter),
                    requireNotNull(request.aaguid), id, info.x, info.y), challenge)
            } else {
                Ceremony.verifyAssertion(request.rpId, requireNotNull(request.authData), challenge, requireNotNull(request.digest))
            }
            val prepared = keystore.prepareSignature(request.rpId, id)
            val kind = when {
                enrolling -> AuthKind.REGISTRATION
                prepared.needsLegacyBinding -> AuthKind.LINK_LEGACY
                else -> AuthKind.ASSERTION
            }
            val outcome = BridgeState.awaitAuthorization(AuthChallenge(
                promptIds.incrementAndGet(), kind, request.rpId, Hex.encode(id), prepared.signature, digest,
            ))
            when (outcome) {
                is AuthOutcome.Signed -> {
                    require(outcome.rawSignature.size == 64)
                    if (prepared.needsLegacyBinding) keystore.linkLegacy(prepared.alias, request.rpId)
                    val response = if (info != null) {
                        Protocol.credentialResponse(request.id, info, outcome.rawSignature)
                    } else Protocol.signatureResponse(request.id, outcome.rawSignature, keystore.publicKey(prepared.alias))
                    if (info != null) keystore.commitNew(info.alias)
                    wire.writeMessage(response)
                    newInfo = null
                    BridgeState.record(request.rpId, label, LogOutcome.SUCCESS, "Approved")
                }
                AuthOutcome.Cancelled -> {
                    BridgeState.record(request.rpId, label, LogOutcome.CANCELLED, "Denied")
                    sendSafely(wire, Protocol.errorResponse(request.id, "user_cancelled"))
                }
                is AuthOutcome.Failure -> {
                    BridgeState.record(request.rpId, label, LogOutcome.ERROR, outcome.message.substringBefore(':'))
                    if (outcome.message !in INTERNAL_CANCEL_REASONS) {
                        sendSafely(wire, Protocol.errorResponse(request.id, outcome.message))
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exc: Exception) {
            val category = Protocol.describeError(exc).substringBefore(':')
            BridgeState.record(request.rpId, label, LogOutcome.ERROR, "Failed")
            sendSafely(wire, Protocol.errorResponse(request.id, category))
        } finally {
            newInfo?.let { keystore.discardNew(it.alias) }
        }
    }

    private fun requireStrongBiometric() {
        if (!keystore.isDeviceSecure()) {
            throw CredentialException("device_not_secure: set a PIN, pattern or password")
        }
        val result = BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (result != BiometricManager.BIOMETRIC_SUCCESS) {
            throw CredentialException("biometric_unavailable: no strong biometric is enrolled")
        }
    }

    private fun sendSafely(wire: JsonWire, payload: String) {
        try {
            wire.writeMessage(payload)
        } catch (exc: Exception) {
            Log.w(TAG, "could not send response: ${exc.message}")
        }
    }

    private fun prefs() = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)

    private fun createNotificationChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return

        val status = NotificationChannel(
            CHANNEL_STATUS,
            getString(R.string.notification_channel_status),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_status_description)
            setShowBadge(false)
        }

        val auth = NotificationChannel(
            CHANNEL_AUTH,
            getString(R.string.notification_channel_auth),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = getString(R.string.notification_channel_auth_description)
            setShowBadge(true)
        }

        manager.createNotificationChannels(listOf(status, auth))
    }

    private fun startForegroundInternal(snapshot: ConnectionSnapshot) {
        val notification = buildStatusNotification(snapshot)
        ServiceCompat.startForeground(
            this,
            STATUS_NOTIFICATION_ID,
            notification,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
        )
    }

    private fun updateStatusNotification(snapshot: ConnectionSnapshot) {
        try {
            NotificationManagerCompat.from(this)
                .notify(STATUS_NOTIFICATION_ID, buildStatusNotification(snapshot))
        } catch (exc: SecurityException) {
            Log.w(TAG, "status notification not permitted", exc)
        }
    }

    private fun buildStatusNotification(snapshot: ConnectionSnapshot): Notification {
        val title = when (snapshot.phase) {
            ConnectionPhase.CONNECTED -> "uKey Bridge: Connected to Linux"
            ConnectionPhase.CONNECTING -> "uKey Bridge: Connecting…"
            ConnectionPhase.DISCONNECTED -> "uKey Bridge: Disconnected"
        }
        val text = "Open uKey for connection details."
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, UKeyService::class.java).setAction(ACTION_STOP)
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .addAction(0, getString(R.string.notification_stop), stopPendingIntent)
            .build()
    }

    private fun showAuthNotification() {
        val manager = NotificationManagerCompat.from(this)
        if (!manager.areNotificationsEnabled()) {
            return
        }

        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            this,
            AUTH_NOTIFICATION_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(this, CHANNEL_AUTH)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_auth_title))
            .setContentText("Open uKey to review a request from your paired laptop.")
            .setContentIntent(openPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .build()

        try {
            manager.notify(AUTH_NOTIFICATION_ID, notification)
        } catch (exc: SecurityException) {
            Log.w(TAG, "authorization notification not permitted", exc)
        }
    }

    private fun cancelAuthNotification() {
        try {
            NotificationManagerCompat.from(this).cancel(AUTH_NOTIFICATION_ID)
        } catch (_: SecurityException) {
            // Permission may have been revoked while the service was running.
        }
    }

    private fun shutDown() {
        generation++
        connectionJob?.cancel()
        connectionJob = null
        client?.close()
        client = null
        BridgeState.resetForServiceStop(currentHost, currentPort)
        cancelAuthNotification()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    companion object {
        private val promptIds = java.util.concurrent.atomic.AtomicLong()
        private const val TAG = "UKeyService"

        const val PREFS_NAME = "ukey_bridge"
        const val KEY_HOST = "host"
        const val KEY_PORT = "port"
        const val KEY_ENABLED = "enabled"
        const val KEY_DEVICE_TOKEN = "device_token"
        const val KEY_PAIRING_PIN = "pairing_pin"
        const val DEFAULT_HOST = "127.0.0.1"
        const val DEFAULT_PORT = 8443

        const val ACTION_CONNECT = "org.ukey.action.CONNECT"
        const val ACTION_FORGET = "org.ukey.action.FORGET"
        const val ACTION_STOP = "org.ukey.action.STOP"
        const val EXTRA_INVITATION = "org.ukey.extra.INVITATION"
        const val EXTRA_USB = "org.ukey.extra.USB"
        const val KEY_USB = "usb"
        const val EXTRA_ENDPOINT_HOST = "org.ukey.extra.ENDPOINT_HOST"
        const val EXTRA_ENDPOINT_PORT = "org.ukey.extra.ENDPOINT_PORT"
        const val KEY_ENDPOINT_HOST = "manual_host"
        const val KEY_ENDPOINT_PORT = "manual_port"
        private const val KEY_LAST_HOST = "last_verified_host"
        private const val KEY_LAST_PORT = "last_verified_port"
        const val EXTRA_HOST = "org.ukey.extra.HOST"
        const val EXTRA_PORT = "org.ukey.extra.PORT"
        const val EXTRA_PAIRING_PIN = "org.ukey.extra.PAIRING_PIN"

        private const val CHANNEL_STATUS = "ukey_bridge_status"
        private const val CHANNEL_AUTH = "ukey_auth_requests"
        private const val STATUS_NOTIFICATION_ID = 1
        const val AUTH_NOTIFICATION_ID = 2

        private val INTERNAL_CANCEL_REASONS = setOf(
            "connection_closed",
            "connection_restarted",
            "bridge_stopped",
            "service_destroyed",
        )
    }
}
