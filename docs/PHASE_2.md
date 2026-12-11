# USB pairing and phone approval on Fedora

Phase 2 is the CLI-first USB workflow. You need the Fedora companion and Android app from the same revision, an authorized USB debugging connection, and a strong biometric enrolled on a supported Android phone. The installed user service binds the phone bridge to loopback. Both devices authenticate the session locally.

## Upgrade the test devices

1. From the Phase 2 checkout, build the Android app first. Use the same Android signing identity as the existing installation. Updating the existing app preserves its Keystore credentials. If Android reports an incompatible signing certificate, stop and locate the original signing key. Uninstalling the app deletes its credentials.
2. Install the Fedora companion from the same checkout. The first Phase 2 daemon start retires old bridge tokens and invitations. Existing site credential records and the saved pause and auto-lock settings are retained. Have an independent login method for accounts already using the prototype.
3. Connect the phone, authorize USB debugging, and establish the tunnel.

```bash
(cd android && ./gradlew testDebugUnitTest assembleDebug)
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
./install.sh
ukey doctor
adb reverse tcp:8443 tcp:8443
ukey pair --json
```

The final command prints a private, single-use invitation valid for 15 minutes. On the phone, open uKey, enter the complete JSON in **Laptop invitation**, and tap **Start / Reconnect**. Compare the displayed fingerprint to the `fp` field on your laptop, then tap **Pair**. Transfer the invitation directly between your devices. Keep it out of messages, demo slides, recordings and shared clipboards. The app stores a Keystore-encrypted reconnect token after it verifies the laptop. Run `ukey devices` to see the phone.

A USB reconnection or reboot can remove the ADB reverse mapping. Restore it with the same command. Open the app and tap **Start / Reconnect** if needed. The saved pairing works across daemon and app restarts as long as the certificate and token remain valid.

## Exercise the actual phone

Run `ukey on` when ready to approve test requests. Keep the phone app visible for the first test. Install the optional field-check dependency in the checkout's virtual environment. Substitute the actual uKey node from `ukey doctor`.

```bash
.venv/bin/python -m pip install 'fido2>=2,<3'
.venv/bin/python scripts/check_phone.py /dev/hidrawN --format packed
```

The check creates a disposable credential for `phase2.ukey.test`. Approve registration, approve signing, then tap **Cancel** on the next request. The runner verifies the RP, presence and verification flags, signature, counter increase and denial. It never contacts a website or modifies an SSH identity. Repeating the check creates another test credential.

For the second registration mode, stop the installed service briefly and start the same daemon in a terminal. This command restores the installed service on exit. Keep the phone connected and use a second terminal for the field check.

```bash
(
  set -e
  systemctl --user stop ukey.service
  trap 'systemctl --user start ukey.service' EXIT
  .venv/bin/python daemon/ukey_daemon.py --no-wireless --no-auto-lock --enabled --attestation none
)
```

Look up the current node with `fido2-token -L` and run the checker again with `--format none`. Approval is required in both modes. Use Ctrl+C in the first terminal to return to the installed service.

## Acceptance and recovery

Record the revision, Fedora and Android versions, and observed result for each check. Use a test phone profile or test laptop account for the identity-change and revocation checks.

| Check | Expected result |
|---|---|
| Restart the daemon and reopen the phone app | The saved pair reconnects. A fresh signing request still prompts. |
| Cancel registration, then retry it | The first enrollment fails. The retry shows a new biometric prompt. |
| Unplug during a pending approval | The request fails, even if an old prompt was open. Restore the tunnel for a fresh attempt. |
| Open a fresh invitation, wait 15 minutes, then try it | Pairing fails. Use `ukey pair --new --json` for a replacement. A redeemed invitation also fails on reuse. |
| Connect the paired phone to a test daemon with a different certificate at the same endpoint | The phone refuses the connection. Confirm the change on the laptop before choosing **Forget laptop** and entering its new invitation. |
| Run `ukey devices revoke ID` with the listed 12-character test-device ID | The active session closes. The old token cannot reconnect. Choose **Forget laptop** and deliberately pair again. |
| Inspect `ukey logs` and the phone diagnostics after the tests | Invitations and bearer tokens should occur only in the intended pairing exchange or explicit invitation display. Keep their values out of the test report. |

If a phone key has been invalidated, use the account's recovery factor and enroll a replacement. If this installation was paused before testing, run `ukey off` when finished. Browser compatibility, Git push approval and automatic Wi-Fi discovery have their own later release checks.
