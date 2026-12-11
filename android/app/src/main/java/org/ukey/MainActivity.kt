package org.ukey

import android.Manifest
import android.app.KeyguardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import org.ukey.crypto.DerUtils
import org.ukey.crypto.KeystoreManager

class MainActivity : AppCompatActivity() {

    private val trust by lazy { TrustedLaptop(this) }
    private lateinit var pinInput: EditText
    private lateinit var pinInputRow: LinearLayout
    private lateinit var pairedStatusRow: LinearLayout
    private lateinit var unpairButton: Button
    private lateinit var routeButton: Button
    private lateinit var statusPill: TextView
    private lateinit var statusDetail: TextView
    private lateinit var securityWarning: LinearLayout
    private lateinit var securityWarningBody: TextView
    private lateinit var logText: TextView
    private lateinit var logScroll: ScrollView

    private lateinit var keystore: KeystoreManager

    private var activePromptTaskId: Long? = null
    private var biometricPrompt: BiometricPrompt? = null

    private val prefs by lazy {
        getSharedPreferences(UKeyService.PREFS_NAME, MODE_PRIVATE)
    }

    private val scanner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val raw = result.data?.getStringExtra("invitation")
        if (result.resultCode == RESULT_OK && raw != null && trust.laptop == null) {
            confirmInvitation(raw)
        } else if (result.data?.hasExtra("error") == true) {
            toast("Camera unavailable. You can paste the laptop invitation.")
        }
    }
    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) scanner.launch(Intent(this, ScanActivity::class.java))
        else toast("Camera permission was declined. You can paste the laptop invitation.")
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (!granted) {
            Toast.makeText(
                this,
                R.string.notification_permission_denied,
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        setContentView(R.layout.activity_main)
        bindViews()
        keystore = KeystoreManager(applicationContext)
        pinInputRow.addView(Button(this).apply {
            text = "Scan laptop QR code"
            setOnClickListener {
                if (ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.CAMERA) ==
                    PackageManager.PERMISSION_GRANTED) scanner.launch(Intent(this@MainActivity, ScanActivity::class.java))
                else cameraPermission.launch(Manifest.permission.CAMERA)
            }
        }, 0)

        // An upgrade retires the old plaintext transport secrets even before pairing.
        prefs.edit().remove(UKeyService.KEY_DEVICE_TOKEN).remove(UKeyService.KEY_PAIRING_PIN).apply()

        routeButton = Button(this).apply {
            text = "Connection options"
            setOnClickListener { chooseRoute() }
        }
        (pairedStatusRow.parent as LinearLayout).addView(routeButton)
        findViewById<Button>(R.id.connectButton).setOnClickListener {
            startBridge()
        }
        findViewById<Button>(R.id.stopButton).setOnClickListener {
            stopBridge()
        }
        findViewById<Button>(R.id.clearLogButton).setOnClickListener {
            BridgeState.clearLog()
            Toast.makeText(this, R.string.logs_cleared, Toast.LENGTH_SHORT).show()
        }
        unpairButton.setOnClickListener {
            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Forget this laptop?")
                .setMessage("You will need a new invitation to reconnect. Site credentials stay on this phone.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Forget") { _, _ ->
                    startService(Intent(this, UKeyService::class.java).setAction(UKeyService.ACTION_FORGET))
                }.show()
        }

        updatePairingUi()
        observeBridgeState()
        checkDeviceSecurity()
        requestNotificationPermissionIfNeeded()

        if (prefs.getBoolean(UKeyService.KEY_ENABLED, true)) {
            startBridge(autoStart = true)
        } else {
            renderConnection(
                ConnectionSnapshot(
                    phase = ConnectionPhase.DISCONNECTED,
                    detail = getString(R.string.error_bridge_not_running),
                ),
            )
        }
    }

    override fun onResume() {
        super.onResume()
        BridgeState.isUiResumed = true
        NotificationManagerCompat.from(this).cancel(UKeyService.AUTH_NOTIFICATION_ID)
        checkDeviceSecurity()
        updatePairingUi()
        BridgeState.pending.value?.let { maybeShowPrompt(it) }
    }

    override fun onPause() {
        BridgeState.isUiResumed = false
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        NotificationManagerCompat.from(this).cancel(UKeyService.AUTH_NOTIFICATION_ID)
        BridgeState.pending.value?.let { maybeShowPrompt(it) }
    }

    private fun bindViews() {
        pinInput = findViewById(R.id.pinInput)
        pinInputRow = findViewById(R.id.pinInputRow)
        pairedStatusRow = findViewById(R.id.pairedStatusRow)
        unpairButton = findViewById(R.id.unpairButton)
        statusPill = findViewById(R.id.statusPill)
        statusDetail = findViewById(R.id.statusDetail)
        securityWarning = findViewById(R.id.securityWarning)
        securityWarningBody = findViewById(R.id.securityWarningBody)
        logText = findViewById(R.id.logText)
        logScroll = findViewById(R.id.logScroll)
    }

    private fun updatePairingUi() {
        val hasToken = trust.laptop != null
        routeButton.visibility = if (hasToken) View.VISIBLE else View.GONE
        if (hasToken) {
            pinInputRow.visibility = View.GONE
            pairedStatusRow.visibility = View.VISIBLE
        } else {
            pinInputRow.visibility = View.VISIBLE
            pairedStatusRow.visibility = View.GONE
        }
    }

    private fun observeBridgeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                launch {
                    BridgeState.connection.collect { snapshot ->
                        renderConnection(snapshot)
                    }
                }
                launch {
                    BridgeState.log.collect { entries ->
                        renderLog(entries)
                    }
                }
                launch {
                    BridgeState.pending.collect { challenge ->
                        if (challenge == null) {
                            cancelPromptIfActive()
                        } else {
                            maybeShowPrompt(challenge)
                        }
                    }
                }
            }
        }
    }

    private fun renderConnection(snapshot: ConnectionSnapshot) {
        updatePairingUi()
        val (label, background) = when (snapshot.phase) {
            ConnectionPhase.CONNECTED ->
                "🟢 Connected" to R.drawable.bg_status_connected
            ConnectionPhase.CONNECTING ->
                "🟡 Connecting" to R.drawable.bg_status_connecting
            ConnectionPhase.DISCONNECTED ->
                "🔴 Disconnected" to R.drawable.bg_status_disconnected
        }
        statusPill.setText(label)
        statusPill.setBackgroundResource(background)

        val endpoint = listOfNotNull(trust.laptop?.name, "${snapshot.host}:${snapshot.port}").joinToString(" · ")
        statusDetail.text = snapshot.detail
            ?.takeIf { it.isNotBlank() }
            ?.let { "$endpoint · $it" }
            ?: endpoint
    }

    private fun renderLog(entries: List<TransactionEntry>) {
        if (entries.isEmpty()) {
            logText.setText(R.string.log_empty)
        } else {
            logText.text = buildString {
                entries.forEach { entry ->
                    val mark = when (entry.outcome) {
                        LogOutcome.SUCCESS -> "✓"
                        LogOutcome.CANCELLED -> "–"
                        LogOutcome.ERROR -> "✕"
                    }
                    append(entry.time)
                    append("  ")
                    append(entry.rpId)
                    append('\n')
                    append("          ")
                    append(entry.action)
                    append("  ")
                    append(mark)
                    entry.detail?.takeIf { it.isNotBlank() }?.let {
                        append(' ')
                        append(it)
                    }
                    append("\n\n")
                }
            }
        }
        logScroll.post {
            logScroll.fullScroll(View.FOCUS_DOWN)
        }
    }

    private fun startBridge(autoStart: Boolean = false) {
        if (trust.laptop == null) {
            if (!autoStart) confirmInvitation(pinInput.text.toString().trim())
            return
        }
        if (autoStart) startConnection(Intent(this, UKeyService::class.java))
        else chooseRoute()
    }

    private fun confirmInvitation(raw: String) {
        if (trust.laptop != null) return
        val peer = runCatching { Invitation.parse(raw).laptop }.getOrNull()
        if (peer == null) {
            toast("Paste the complete invitation from your laptop.")
            return
        }
        fun pair(usb: Boolean) {
            pinInput.text.clear()
            val intent = Intent(this, UKeyService::class.java).setAction(UKeyService.ACTION_CONNECT)
                .putExtra(UKeyService.EXTRA_INVITATION, raw).putExtra(UKeyService.EXTRA_USB, usb)
            startConnection(intent)
            hideKeyboard()
        }
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Pair with ${peer.name}?")
            .setMessage("Compare this fingerprint with the one on your laptop.\n\n${peer.fingerprint}")
            .setNegativeButton("Cancel", null)
            .setNeutralButton("USB tunnel") { _, _ -> pair(true) }
            .setPositiveButton("Pair") { _, _ -> pair(false) }.show()
    }

    private fun chooseRoute() {
        val peer = trust.laptop ?: return
        val intent = Intent(this, UKeyService::class.java).setAction(UKeyService.ACTION_CONNECT)
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Connect to ${peer.name}")
            .setItems(arrayOf("Find on Wi-Fi", "Enter laptop address", "Use USB tunnel")) { _, route ->
                when (route) {
                    0 -> startConnection(intent.putExtra(UKeyService.EXTRA_USB, false))
                    1 -> showEndpointDialog(intent, peer)
                    2 -> startConnection(intent.putExtra(UKeyService.EXTRA_USB, true))
                }
            }.show()
    }

    private fun showEndpointDialog(intent: Intent, peer: Laptop) {
        val host = EditText(this).apply { setSingleLine(); hint = "Laptop host"; setText(peer.host) }
        val port = EditText(this).apply {
            setSingleLine()
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            hint = "Port"
            setText(peer.port.toString())
        }
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 8, 32, 8)
            addView(host)
            addView(port)
        }
        val dialog = androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Laptop address").setView(fields)
            .setNegativeButton("Cancel", null).setPositiveButton("Connect", null).show()
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
            val address = host.text.toString().trim()
            val number = port.text.toString().toIntOrNull()
            if (address.length !in 1..253 || !address.matches(Regex("[A-Za-z0-9:.%-]+"))) {
                host.error = "Enter a hostname or IP address"
            } else if (number == null || number !in 1..65535) {
                port.error = "Use a port from 1 to 65535"
            } else {
                startConnection(intent.putExtra(UKeyService.EXTRA_ENDPOINT_HOST, address)
                    .putExtra(UKeyService.EXTRA_ENDPOINT_PORT, number)
                    .putExtra(UKeyService.EXTRA_USB, false))
                dialog.dismiss()
            }
        }
    }

    private fun startConnection(intent: Intent) {
        try { ContextCompat.startForegroundService(this, intent) }
        catch (_: IllegalStateException) { toast("Open uKey in the foreground to reconnect.") }
        catch (_: SecurityException) { toast("Android could not start the connection. Check app permissions.") }
    }

    private fun stopBridge() {
        prefs.edit().putBoolean(UKeyService.KEY_ENABLED, false).apply()
        startService(
            Intent(this, UKeyService::class.java).setAction(UKeyService.ACTION_STOP),
        )
        BridgeState.cancelPending("bridge_stopped")
        renderConnection(
            ConnectionSnapshot(
                phase = ConnectionPhase.DISCONNECTED,
                detail = "Bridge stopped",
            ),
        )
    }

    private fun checkDeviceSecurity() {
        val keyguard = getSystemService(KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = keyguard?.isDeviceSecure == true
        val strongBiometric = BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

        when {
            !deviceSecure -> {
                securityWarning.visibility = View.VISIBLE
                securityWarningBody.setText(R.string.security_warning_no_lock)
            }
            !strongBiometric -> {
                securityWarning.visibility = View.VISIBLE
                securityWarningBody.setText(R.string.security_warning_no_biometric)
            }
            else -> {
                securityWarning.visibility = View.GONE
            }
        }
    }

    private fun maybeShowPrompt(challenge: AuthChallenge) {
        if (!BridgeState.isUiResumed ||
            !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
        ) {
            return
        }
        if (activePromptTaskId == challenge.taskId) {
            return
        }
        if (activePromptTaskId != null) {
            // The daemon serializes requests, so this should not normally
            // happen. Fail closed rather than stacking biometric prompts.
            BridgeState.submit(
                challenge.taskId,
                AuthOutcome.Failure("authorization_busy: another prompt is active"),
            )
            return
        }

        if (!keystore.isDeviceSecure()) {
            BridgeState.submit(
                challenge.taskId,
                AuthOutcome.Failure(getString(R.string.error_device_not_secure)),
            )
            return
        }
        val biometricResult = BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (biometricResult != BiometricManager.BIOMETRIC_SUCCESS) {
            BridgeState.submit(
                challenge.taskId,
                AuthOutcome.Failure(getString(R.string.error_no_biometric)),
            )
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult,
                ) {
                    val outcome = try {
                        check(BridgeState.pending.value === challenge)
                        val signature = result.cryptoObject?.signature
                            ?: throw IllegalStateException("biometric result has no signature")
                        check(signature === challenge.signature)
                        signature.update(challenge.digest)
                        AuthOutcome.Signed(DerUtils.derToRaw(signature.sign()))
                    } catch (exc: Exception) {
                        AuthOutcome.Failure(
                            "signature_error: ${exc.message ?: exc.javaClass.simpleName}",
                        )
                    }
                    finishPrompt(challenge, outcome)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val outcome = when (errorCode) {
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_CANCELED,
                        -> AuthOutcome.Cancelled

                        else -> AuthOutcome.Failure("biometric_error_$errorCode: $errString")
                    }
                    finishPrompt(challenge, outcome)
                }

                override fun onAuthenticationFailed() {
                    // Keep the prompt open so the user can retry.
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(when (challenge.kind) {
                AuthKind.REGISTRATION -> "Create security key"
                AuthKind.LINK_LEGACY -> "Link existing key to this service"
                AuthKind.ASSERTION -> if (challenge.rpId.startsWith("ssh:")) "Approve SSH authentication" else "Approve sign-in"
            })
            .setSubtitle(getString(R.string.biometric_subtitle, challenge.rpId))
            .setDescription(if (challenge.kind == AuthKind.LINK_LEGACY) "Confirm this is the original service for the existing key." else "Use your biometric to approve this request.")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(getString(R.string.biometric_cancel))
            .build()

        activePromptTaskId = challenge.taskId
        biometricPrompt = prompt
        NotificationManagerCompat.from(this).cancel(UKeyService.AUTH_NOTIFICATION_ID)
        try {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(challenge.signature))
        } catch (exc: Exception) {
            finishPrompt(
                challenge,
                AuthOutcome.Failure(
                    "biometric_prompt_failed: ${exc.message ?: exc.javaClass.simpleName}",
                ),
            )
        }
    }

    private fun finishPrompt(challenge: AuthChallenge, outcome: AuthOutcome) {
        if (activePromptTaskId != challenge.taskId) {
            return
        }
        activePromptTaskId = null
        biometricPrompt = null
        BridgeState.submit(challenge.taskId, outcome)
    }

    private fun cancelPromptIfActive() {
        val prompt = biometricPrompt ?: run {
            activePromptTaskId = null
            return
        }
        activePromptTaskId = null
        biometricPrompt = null
        prompt.cancelAuthentication()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun hideKeyboard() {
        val input = getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager
        input?.hideSoftInputFromWindow(currentFocus?.windowToken, 0)
        currentFocus?.clearFocus()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }
}
