# Pair on Wi-Fi and manage uKey on Fedora

Use the Fedora companion and Android app from this branch. The hub is a local browser application that opens from Fedora's applications menu. The phone discovers the laptop over the local network and checks the laptop certificate before sending its invitation or saved token.

## Install and pair

1. Build the Android APK from this checkout with `(cd android && ./gradlew testDebugUnitTest assembleDebug)`. Transfer `android/app/build/outputs/apk/debug/app-debug.apk` to the phone and open it with Android's package installer. An in-place upgrade must use the same Android signing identity as your existing uKey app. Keep the existing installation if Android reports a signing conflict. Uninstalling deletes its hardware credentials.
2. Run `./install.sh` from the Phase 3 checkout in your Fedora login session. Installing switches the systemd user service and CLI to this checkout. It honors your saved wireless, signing and auto-lock preferences. Fresh installations start in USB mode.
3. Put the devices on the same Wi-Fi and open **uKey Hub** in the laptop's applications menu. Turn **Wi-Fi connection** on and choose **Pair a phone**. In Android uKey, choose **Scan laptop QR code**, allow camera access, and aim at the QR. Check the displayed certificate fingerprint on both devices and tap **Pair**. Normal Wi-Fi pairing needs neither a cable nor ADB.
4. Confirm the phone appears in the hub. Enable **Phone approvals** when you want the laptop to request signatures. Turn **Lock on disconnect** on only if you want a lost connection to lock Fedora after the configured grace period. Closing or locking the hub tab leaves the phone connection running.
5. An existing Phase 2 phone can choose **Find on Wi-Fi** with its original laptop identity. If you deliberately replaced the laptop identity, verify it locally, forget the old laptop in the phone app, and pair with a fresh invitation. This keeps the phone's site credentials.

Opening a bookmarked bare hub address shows the locked page. Open the app-menu launcher again to authorize the tab. The private launch link lasts 60 seconds. A pairing invitation lasts 15 minutes and works once. Generating a new invitation replaces the previous one.

## Fallbacks

| Symptom | What to do |
|---|---|
| Camera denied or QR difficult to scan | Expand **Manual invitation** in the hub. Enter the complete JSON in the phone, then compare fingerprints. |
| Discovery unavailable or Wi-Fi address changed | Check **Connection details** in the hub. On the paired phone choose **Enter laptop address** and enter that address and port. Choose **Find on Wi-Fi** to restore automatic discovery. |
| Laptop has multiple network adapters | Use the reachable Wi-Fi address and the advertised signer port. A manually selected address undergoes the same certificate check. |
| Strict Fedora firewall | In the firewall configuration for the active trusted network zone, allow mDNS (UDP 5353) for discovery and the displayed TCP signer port (default 8443) for the phone. The hub itself binds to loopback. |
| Campus or guest Wi-Fi isolates devices | Use a network that allows peers to connect, or turn Wi-Fi off in the hub, authorize USB debugging, run the displayed `adb reverse` command, and select **Use USB tunnel** on the paired phone. For first-time USB pairing choose **USB tunnel** in the invitation dialog. |
| No browser or desktop shortcut | Use `ukey wireless on`, `ukey pair --json`, `ukey devices`, `ukey devices revoke ID`, `ukey on`, `ukey off`, or `ukey auto-lock on/off`. To open the hub in another local browser use `ukey hub --print-url` and keep that one-time link private. |
| Phone force-stopped or notifications denied | Reopen the phone app and start the saved connection. Keep it visible to approve if Android hides notifications. A normal notification opens the app for review. |
| Laptop certificate differs | Check the identity on the laptop. Replace the saved pairing only after you confirm the change. |

## Physical acceptance

Record the exact revision, APK signing identity, phone model, Fedora version, network and result. Keep pairing invitations out of screenshots. Use the field check from [Phase 2](PHASE_2.md) to verify a real signature and denial over Wi-Fi.

- Start without USB. Pair from the hub using a QR, repeat using manual entry with camera permission denied, and confirm an expired invitation fails.
- Reboot Fedora, suspend and resume it, and move both devices to another LAN with a different address. Check that the saved phone connects and a fresh request still requires approval.
- Background and lock the phone. Confirm the notification keeps site details private. Open it, review the request, then deny. Repeat after revoking the phone from the hub.
- Block discovery on a test network with peer connectivity. Verify the manual route. Then use USB on a network with client isolation. Check the original pinned certificate on both routes.
- For the 20-trial reconnect measurement, run `.venv/bin/python scripts/check_reconnect.py` on the laptop. Keep a single enrolled phone in automatic Wi-Fi mode with USB disconnected. The script measures from immediately before link restoration, prints each observed time, and passes at 19 of 20 within 10 seconds. Record actual results before marking Phase 3 complete.
