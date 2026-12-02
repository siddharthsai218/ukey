# Security Architecture

uKey is designed to bring hardware-grade FIDO2 authentication to Linux workstations using the secure hardware enclave already present in modern Android devices.

---

## Architectural Principles

### 1. Hardware Key Isolation
* **Non-Exportable Private Keys:** Cryptographic keys (P-256 / ES256) are generated inside Android's hardware keystore (`AndroidKeyStore`). Key material is isolated in physical silicon (Google Titan M, Samsung Knox, ARM TrustZone) and cannot be extracted by the host, the operating system, or user-space applications.
* **Hardware Enforcement:** The client enforces StrongBox or Trusted Execution Environment (TEE) backing; software-backed keys are explicitly rejected.

### 2. Physical Biometric Presence Verification
* **Per-Assertion Biometric Authorization:** Registration and signing each trigger Android’s native `BiometricPrompt` on the phone.
* **Zero Silent Signatures:** Unlike disk-stored SSH keys (`~/.ssh/id_ed25519`) or automated scripts, no assertion can be signed without physical human biometric presence.

### 3. Local transport and laptop controls
* **Zero Cloud Dependence:** uKey operates entirely offline. No telemetry, no relays, and no third-party cloud infrastructure.
* **Safe-by-Default Binding:** Fresh installations use a loopback phone listener for USB. Enabling Wi-Fi allows the signer to listen on LAN interfaces while paired devices or a valid invitation exist. DNS-SD publishes the service port and public certificate fingerprint. The phone authenticates candidates using its pinned TLS certificate. The browser hub always binds to loopback. Its one-time launch capability comes from the Linux user’s private control socket.
* **Zero-PIN Token Authentication:** The phone checks the invited SHA-256 certificate fingerprint during the TLS 1.3 handshake before sending the invitation or a device token. The authenticated hub or owner’s CLI issues a single-use 128-bit invitation with a 15-minute lifetime. Revocation from the CLI also closes the current session. [Pairing and recovery](docs/PHASE_2.md)

### 4. Linux Kernel Integration
* **Standard User-Space Subsystems:** Emulates USB HID security keys through the standard Linux `/dev/uhid` interface without requiring custom kernel modules or privileged out-of-tree drivers.
* **Metadata Integrity:** Local configuration and credential mappings are stored with restricted POSIX permissions (`0600`) in `~/.config/ukey/`.
