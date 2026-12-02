<div align="center">

<img src="assets/ukey-banner.png" alt="uKey — Your Android phone as a virtual FIDO2 security key for Linux" width="100%">

<br />

### Your Android phone, as a virtual FIDO2 security key for Linux

An open-source authenticator: a Python daemon creates a USB-style HID security key through `/dev/uhid`, while an Android app keeps the P-256 key inside AndroidKeyStore and approves signatures with a biometric fingerprint prompt.

<br />

<p align="center">
  <a href="https://docs.kernel.org/hid/uhid.html"><img src="https://img.shields.io/badge/Kernel-/dev/uhid-22C55E.svg?style=flat-square&logo=linux&logoColor=white" alt="Linux Kernel /dev/uhid"></a>
  <a href="https://developer.android.com/privacy-and-security/keystore"><img src="https://img.shields.io/badge/Android-AndroidKeyStore-10B981.svg?style=flat-square&logo=android&logoColor=white" alt="AndroidKeyStore"></a>
  <a href="https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html"><img src="https://img.shields.io/badge/Protocol-FIDO2%20%2F%20CTAP2-06B6D4.svg?style=flat-square" alt="FIDO2 / CTAP2"></a>
  <a href="https://github.com/siddharthsai218/ukey/actions"><img src="https://github.com/siddharthsai218/ukey/actions/workflows/test.yml/badge.svg" alt="Tests"></a>
  <a href="https://www.gnu.org/licenses/gpl-3.0"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square" alt="License: GPLv3"></a>
</p>

**[Website](https://siddharthsai218.github.io/ukey/)** · **[Architecture](ARCHITECTURE.md)** · **[Status](docs/STATUS.md)** · **[Security Policy](SECURITY.md)** · **[Quickstart](#quickstart)**

</div>

---

## What works today

| Area | State | Evidence |
|---|---|---|
| UHID virtual device | **Working** | `fido2-token -L` / `-I` show a `FIDO_2_0` token on a `/dev/hidraw` node |
| CTAPHID framing | **Working** | `tests/test_phase1.py`; INIT, PING, CBOR, CANCEL, KEEPALIVE, fragmentation |
| CTAP2 `getInfo` | **Working** | Python tests; `fido2-token -I` |
| CTAP2 `makeCredential` | **Working** | Python tests; `fido2-cred -M` / `-V`; non-resident, packed self-attestation |
| CTAP2 `getAssertion` | **Working** | Python tests; `fido2-assert -G` / `-V`; ES256 |
| Phone pairing | **Working** | `tests/test_pairing.py`; single-use invitation, pinned TLS 1.3, 256-bit device token, lockout, revoke |
| Android signer | **Working** | Kotlin source and unit tests; StrongBox preferred, TEE fallback |
| Credential metadata | **Working** | `~/.config/ukey/credentials.json`; credential ID, RP ID, public key |
| Local controls | **Working** | `ukeyctl` menu/status/config/doctor; dashboard on `127.0.0.1:8444` |
| Auto-lock | **Opt-in** | `tests/test_auto_lock.py`; proximity session lock |
| Fedora installer | **Verified** | `install.sh`; verified on Fedora 43 with systemd user service |

## Development Status & Roadmap

- **Host Workflows:** End-to-end testing for browser WebAuthn and OpenSSH `ecdsa-sk` key workflows is actively underway.
- **CTAP1 / PAM:** Backward-compatibility layer for PAM/sudo login is in active development.
- **Protocol Depth:** Discoverable (resident) credentials (`rk=true`) are outside the current release scope.
- See [`docs/STATUS.md`](docs/STATUS.md) for the live ledger of every feature and test.

---

## Quickstart

Run these commands in a Fedora Workstation login session, as the user who will use uKey. Keep the checkout in its installation directory. The command links and systemd user unit refer to that directory.

```bash
./install.sh
ukey --help
ukey status
ukey doctor
fido2-token -L
```

The installer uses sudo for the system packages and device permissions. It starts the daemon under your login account and checks that the local hub and the uKey device are reachable. A fresh installation starts on USB loopback. Wi-Fi can be enabled from uKey Hub. An upgrade preserves your stored wireless preference, signing pause, auto-lock setting and credentials. The phone can be disconnected during the device check.

In a new terminal, either `ukey` or `ukeyctl` opens the terminal controls. If Fedora cannot find the commands, run `./install.sh --cli-only` and follow the printed PATH instruction. From the checkout, `./scripts/ukey status` also works.

| What you see | What to check |
|---|---|
| Service inactive | Run `systemctl --user start ukey.service`, then `ukey status`. If startup fails, read `ukey logs`. |
| Cannot connect to the user bus | Run the command from a terminal in your Fedora login session. |
| No virtual security key | Run `ukey doctor`. Check the UHID device permissions, then use the actual node printed by `fido2-token -L` with `fido2-token -I /dev/hidrawN`. |
| Hub unreachable | Run `ukey logs` and check for a port conflict on loopback port 8444. Use `ukey status` from the terminal. |

**Phase 1 acceptance on Fedora.** Run the commands above in a fresh test account. Confirm that `doctor` reports an active service, a reachable local hub and a uKey node visible to libfido2. In a disposable existing installation, record the saved config and credential and pairing file hashes, run the installer again, and compare them before connecting a phone. Confirm the saved signing and lock settings still match. In the test account, stop the service, check the recovery hint from `ukey status`, restart it, and repeat `ukey doctor`. The live upgrade check needs the Fedora kernel device and systemd user session.

### Other distributions

The installer has package branches for Fedora, Debian/Ubuntu, Arch, and openSUSE. On other distributions, install `libfido2` and `python3-venv`, run `./setup_udev.sh`, create the virtual environment, and start the daemon.

---

## Pair an Android phone

For cable-free pairing, open **uKey Hub** from the Fedora applications menu, turn on **Wi-Fi connection**, and scan the invitation with the Android app. [Wi-Fi setup, fallbacks and physical checks](docs/PHASE_3.md)

For USB, install the Android app and Fedora companion from the same revision. Run `adb reverse tcp:8443 tcp:8443` and `ukey pair --json`. Paste the invitation into the phone app, check the fingerprint against your laptop, and confirm pairing. The phone uses its saved token on subsequent connections. [Upgrade instructions, phone checks and recovery](docs/PHASE_2.md)

### Local controls

```bash
./scripts/ukeyctl status
./scripts/ukeyctl doctor
./scripts/ukeyctl menu          # interactive terminal control center
./scripts/ukeyctl web           # http://127.0.0.1:8444
```

The owner-authenticated hub shows the daemon state and paired devices. Run `ukey pair` in the terminal to view a short-lived invitation.

---

## Architecture

```
Linux host
  libfido2 / fido2-*  ──►  /dev/hidrawN  ◄──  Linux kernel /dev/uhid
                                                    ▲
                                                    │ HID reports
                                      uKey Python daemon
                                        ├─ CTAPHID framing
                                        ├─ CTAP2 engine
                                        ├─ credential metadata
                                        ├─ pairing manager
                                        ├─ signer bridge (TLS 1.3 :8443)
                                        └─ local dashboard (:8444)
                                                    ▲
                                                    │ pinned TLS over Wi-Fi or USB loopback
                                                    ▼
                                      Android app (hardware signer)
                                        ├─ pairing / token auth
                                        ├─ BiometricPrompt
                                        └─ AndroidKeyStore P-256 key
                                             ├─ StrongBox preferred
                                             └─ TEE fallback
```

The daemon holds a private TLS server key. Site and SSH signing keys stay on the phone. It asks the signer to sign; the phone gates that operation behind a biometric prompt and keeps the key inside AndroidKeyStore.

---

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m py_compile daemon/*.py scripts/ukeyctl
bash -n install.sh setup_udev.sh scripts/setup_pam_sudo.sh
```

Coverage includes CTAPHID framing, CBOR canonicalization, CTAP2 make/assert, configuration validation, auto-lock behavior, pairing/token auth, and the signer bridge. CI runs Python 3.10–3.12 plus Android unit tests, debug assembly, and shell and systemd syntax checks.

---

## Security Architecture

uKey is designed local-first with defense in depth:

- **Hardware Key Isolation:** P-256 private keys are generated inside Android's hardware keystore (`AndroidKeyStore`) with StrongBox / TEE backing. Software keys are rejected. Keys never leave physical silicon.
- **Biometric Presence:** Registration and each assertion require `BiometricPrompt` authorization on the phone.
- **Local Loopback Transport:** Default binding to `127.0.0.1` via `adb reverse`. Zero cloud dependence and zero external telemetry.
- **Safe Defaults:** Config file stored with `0600` permissions in `~/.config/ukey/`.

Read [`SECURITY.md`](SECURITY.md) for full architectural details.

---

## License

GPL-3.0. See [`LICENSE`](LICENSE).

Developed by **BYN Siddharth Sai**.
