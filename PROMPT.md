# MASTER INSTRUCTION TO AI: COMPLETE, HARDEN, AND SHIP uKey

> **HOW TO USE THIS PROMPT:**  
> Feed this entire document to the AI assistant. This is an end-to-end operational directive. You are instructed to reorganize the repository, eliminate all critical security flaws, and deliver a fully functional, verified product ready for a live hardware demonstration on Linux and Android.

---

## 1. PROJECT IDENTITY & MISSION

You are acting as a **Principal Systems & Security Engineer**. You are working on **uKey**, an open-source project that bridges an Android phone's secure hardware chip (StrongBox / TEE) to the Linux kernel via `/dev/uhid` as an emulated USB FIDO2/CTAP2 security key.

* **Target Goal:** Transform uKey from an in-progress prototype into an airtight, production-grade, working product that can be plugged in via USB and demonstrated live on stage with zero flakiness.
* **Standards:** FIDO2.0 / CTAP2.0 / WebAuthn, Linux UHID ABI, Android KeyStore, TLS 1.3.
* **Core Rule:** **NO MOCKS IN PRODUCTION PATHS. NO SHORTCUTS. NO HALF-BAKED STUBS.** The project must actually work with real Linux tools (`fido2-token`, `fido2-cred`, `fido2-assert`, `pam-u2f`, OpenSSH) and a physical Android phone.

---

## 2. STEP 0: REORGANIZE & CLEAN UP THE REPOSITORY

The current workspace has accumulated temporary artifacts, duplicate docs, and extraneous frontend files. Reorganize and clean the repository immediately:

1. **Delete non-essential and stray files:**
   * Remove `components/` (contains React/Next.js demo animations irrelevant to the core product).
   * Remove root duplicates or temporary files: `AGENTS.md`, `skills-lock.json`, `conference_talk_proposal.md`, `COMPLETION_PLAN.md`.
2. **Consolidate Documentation:**
   * Ensure `docs/` is the single source of truth for detailed specifications (`ARCHITECTURE.md`, `SECURITY.md`, `STATUS.md`). Keep only a clean, concise `README.md` at the root pointing to `docs/`.
3. **Target Structure:**
   ```
   ukey/
   ├── daemon/                   # Python Linux Daemon
   │   ├── ukey_daemon.py        # Core event loop, UHID driver, CTAP2 engine
   │   ├── ukey_pairing.py       # Pairing PIN & device token manager
   │   ├── ukey_config.py        # Configuration manager (strict validation, atomic writes)
   │   ├── ukey_web.py           # Local management web console (127.0.0.1:8444)
   │   ├── ukey_tls.py           # [NEW] TLS 1.3 certificate generation & validation
   │   └── mock_signer.py        # Automated CI-only test double (never used in production)
   ├── android/                  # Native Kotlin Android Application
   │   └── app/src/main/java/org/ukey/
   │       ├── MainActivity.kt   # Pairing UI, live connection state, transaction log
   │       ├── UKeyService.kt    # Foreground service, BiometricPrompt dispatch
   │       ├── BridgeState.kt    # Shared observable state & audit log
   │       ├── Protocol.kt       # JSON wire framing and validation
   │       ├── net/              # Networking & TLS socket client
   │       │   └── DaemonClient.kt
   │       └── crypto/           # AndroidKeyStore, P-256 hardware isolation, DER parsing
   │           ├── KeystoreManager.kt
   │           ├── DerUtils.kt
   │           ├── EcUtil.kt
   │           └── Hex.kt
   ├── tests/                    # Automated regression & security tests
   ├── scripts/                  # System utilities (ukeyctl, setup_pam_sudo.sh)
   ├── systemd/                  # ukey.service user unit
   ├── docs/                     # Technical specifications & security model
   ├── install.sh                # Workstation installer
   └── setup_udev.sh             # Linux kernel udev / ACL rule installer
   ```

---

## 3. STEP 1: RESOLVE CRITICAL SECURITY VULNERABILITIES

Fix every one of the following vulnerabilities with absolute zero compromise:

### 1. Mandate TLS 1.3 Transport Encryption (Eliminate Cleartext TCP)
* **Vulnerability:** Raw `socket.socket` on port 8443 transmits PINs, bearer tokens, RP IDs, and challenge hashes in cleartext.
* **Fix Implementation:**
  * Implement `daemon/ukey_tls.py` to generate and manage a local self-signed EC P-256 certificate and private key stored at `~/.config/ukey/daemon_cert.pem` and `~/.config/ukey/daemon_key.pem` with strict `0600` permissions.
  * Wrap `SignerBridge` server socket using `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)`.
  * Compute and display the certificate's SHA-256 fingerprint during pairing (`ukeyctl pair`).
  * In `android/.../net/DaemonClient.kt`, replace raw `Socket` with `SSLSocket`. Implement a `TrustManager` that pins the daemon's certificate fingerprint confirmed during the pairing handshake.
  * Over USB (`adb reverse tcp:8443 tcp:8443`), TLS must operate over the loopback tunnel seamlessly.

### 2. Remove the Localhost Authentication Bypass
* **Vulnerability:** In `daemon/ukey_daemon.py` lines 291–300, a local socket remaining silent for 150ms is automatically granted authenticated signer status as `"Localhost Mock"`. Any local process can hijack the security key.
* **Fix Implementation:**
  * **Completely delete** this silent bypass.
  * Enforce that **every connection without exception** must provide a valid `{"action": "auth", "token": "<token>"}` or execute the pairing handshake with a valid PIN.
  * Update `daemon/mock_signer.py` and all test fixtures to issue a valid test token handshake.

### 3. Stop Leaking Active PIN via Web Console API
* **Vulnerability:** `ukey_web.py` exposes `active_pin` in the `GET /api/status` response on `http://127.0.0.1:8444`.
* **Fix Implementation:**
  * Remove `active_pin` from all HTTP API payloads.
  * The 6-digit PIN must only be visible via `ukeyctl pair` in the authenticated user's terminal session.

### 4. Require BiometricPrompt for `makeCredential` (Android)
* **Vulnerability:** `UKeyService.kt` creates credentials silently in `handleMakeCredential` without prompting the user, yet claims User Verification (UV) to the relying party.
* **Fix Implementation:**
  * Update `handleMakeCredential` to display a native `BiometricPrompt` showing:
    * Title: `Register Security Key`
    * Subtitle: Requesting RP ID (e.g., `github.com` or `pam://hostname`)
    * Description: `Scan your fingerprint to create a hardware credential`
  * Generate and return the public key credential **only after** successful biometric confirmation. If canceled or failed, return `CTAP2_ERR_OPERATION_DENIED (0x27)`.

### 5. Persist Monotonic `sign_count` and Lockout State to Disk
* **Vulnerability:** Daemon restart resets `_sign_count` to 0, which can trigger authenticator cloning alarms in relying parties. In-memory failed PIN attempt counters reset on process crash.
* **Fix Implementation:**
  * Store `sign_count` atomically in `~/.config/ukey/credentials.json`. Load on startup; update before sending assertion responses.
  * Persist `_failed_pin_attempts` and `_pin_lockout_until` in `~/.config/ukey/pairing.json`.
  * Use `hmac.compare_digest` for all PIN and token comparisons to eliminate timing attack vectors.

### 6. Enforce Strict POSIX Permissions
* Set `0600` on `credentials.json` upon creation.
* Remove the `chmod 0666 /dev/uhid` fallback from `setup_udev.sh`. If `setfacl` fails, abort with an explicit error requiring ACL configuration.

---

## 4. STEP 2: MAKE IT WORK END-TO-END (REAL HARDWARE DEMO)

Deliver a fully working USB setup verified through physical/virtual execution:

1. **Android Foreground Service Stability:**
   * Ensure `UKeyService` stays active with an explicit foreground notification (`FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE`).
   * Handle USB disconnect/reconnect and phone screen-off states cleanly with auto-reconnect backoff in `DaemonClient.kt`.
2. **Linux Daemon Protocol Engine:**
   * Test the complete flow with standard Linux FIDO2 tools:
     ```bash
     # 1. Device detection
     fido2-token -L
     fido2-token -I /dev/hidrawX

     # 2. Make Credential (phone must buzz and prompt for biometric)
     fido2-cred -M -h <(echo -n "test_hash_32_bytes_long_1234567") -i test_rp.com

     # 3. Get Assertion (phone must prompt and sign)
     fido2-assert -G -h <(echo -n "test_hash_32_bytes_long_1234567") -i test_rp.com ...
     ```
3. **OpenSSH Hardware Key Integration:**
   * Validate: `ssh-keygen -t ecdsa-sk -O application=ssh: -f ~/.ssh/id_test_sk`
   * Ensure the daemon formats CTAP2 CBOR responses so OpenSSH's client parser accepts the hardware-backed key cleanly.

---

## 5. STEP 3: TESTING & VERIFICATION REQUIREMENTS

Do not consider any task done without running and passing verification:

1. **Unit Test Suite:**
   * Run: `.venv/bin/python -m unittest discover -s tests -v`
   * Every existing test (39 tests) must pass.
   * Add new dedicated tests for:
     * TLS handshake & fingerprint verification (`tests/test_tls.py`).
     * `sign_count` persistence across daemon restarts.
     * PIN brute-force persistence across restarts.
2. **Android Tests:**
   * Run: `cd android && ./gradlew test`
   * Ensure all unit tests in `DerUtilsTest.kt` pass and add test coverage for `Protocol.kt` JSON parsing.
3. **Lint & Static Check:**
   * Run: `.venv/bin/python -m py_compile daemon/*.py scripts/ukeyctl`
   * Ensure zero syntax warnings or unresolved imports.

---

## 6. EXECUTION RULES FOR THE AI

* **Commit Discipline:** Make atomic git commits for each completed phase (e.g., `refactor: clean repository structure`, `security: implement TLS 1.3 on signer bridge`, `feat: add biometric prompt to makeCredential`).
* **Do Not Break Working Functionality:** Keep existing passing CTAP2 framing, UHID driver, and auto-lock mechanisms fully intact.
* **Produce Output:** When finished, provide a clear, bulleted report of:
  1. Files removed / reorganized.
  2. Security fixes implemented and lines modified.
  3. Commands to run and verify the live USB demo on a workstation.
