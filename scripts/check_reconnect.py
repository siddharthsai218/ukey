#!/usr/bin/env python3
"""Measure physical Wi-Fi reconnections against the Phase 3 release target."""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "daemon"))
from ukey_control import ControlError, pairing_request


def connected():
    status = pairing_request("status")
    if not status["wireless"]:
        raise ValueError("Enable Wi-Fi connection in uKey Hub")
    return status["connected"]


def main():
    print("Use one paired phone in Find on Wi-Fi mode and remove any USB tunnel.")
    print("Each timer begins before you restore the link. Time spent restoring it counts.")
    results = []
    for number in range(1, 21):
        input(f"Trial {number}/20: disconnect Wi-Fi on the phone, then press Enter. ")
        while connected():
            input("The laptop still sees the phone. Wait for disconnection and press Enter. ")
        input("Press Enter immediately BEFORE restoring Wi-Fi, then restore it. ")
        start = time.monotonic()
        elapsed = None
        while time.monotonic() - start <= 10:
            if connected():
                observed = time.monotonic() - start
                if observed <= 10:
                    elapsed = observed
                break
            time.sleep(0.1)
        results.append(elapsed is not None)
        print(f"Trial {number}: " + (f"{elapsed:.2f}s" if elapsed is not None else "missed 10s"))
    print(f"{sum(results)}/20 reconnections observed within 10 seconds")
    return 0 if sum(results) >= 19 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        sys.exit("Trial series interrupted")
    except (ValueError, ControlError) as error:
        sys.exit(str(error))
