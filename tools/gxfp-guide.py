#!/usr/bin/env python3
"""gxfp-guide - show the finger-position guide as text in a terminal.

libfprint and fprintd have no way to say "move your finger up": the only
channel is a fixed set of status strings (enroll-retry-scan, ...). The driver
writes the hint to a file instead, and this script prints it:

    sudo python3 tools/gxfp-guide.py    # keep this open
    fprintd-enroll                      # in another terminal

The file is one key=value per line:

    state=enroll|verify|idle
    stage=3
    stages=12
    hint=press|hold|move-up|move-down|move-left|move-right
    coverage=0.62
    pair=87
"""

import os
import sys
import time

GUIDE = os.environ.get("GXFP5120_GUIDE_FILE", "/run/gxfp5120/guide")
# the sensor decodes in display orientation; if the arrows come out reversed
# on a given panel, this is the switch to reach for
FLIP = os.environ.get("GXFP5120_GUIDE_FLIP") == "1"

HINTS = {
    "move-up": "Move your finger up",
    "move-down": "Move your finger down",
    "move-left": "Move your finger left",
    "move-right": "Move your finger right",
    "press": "Place your finger on the sensor",
    "hold": "Hold still",
}


def read_guide():
    try:
        with open(GUIDE, encoding="ascii", errors="replace") as fh:
            out = {}
            for line in fh:
                key, _, value = line.strip().partition("=")
                if key:
                    out[key] = value
            return out
    except OSError:
        return {}


def format_line(state):
    kind = state.get("state", "idle")
    if kind not in ("enroll", "verify"):
        return "Ready (waiting for fprintd)"
    hint = state.get("hint", "hold")
    if FLIP:
        hint = {"move-up": "move-down", "move-down": "move-up"}.get(hint, hint)
    text = HINTS.get(hint, "Place your finger on the sensor")
    stage = state.get("stage", "0")
    stages = state.get("stages", "12")
    where = "verifying" if kind == "verify" else f"finger {stage} of {stages}"
    bits = [f"[{where}]", text]
    cov = state.get("coverage", "")
    if cov:
        try:
            bits.append(f"(sensor covered {float(cov) * 100:.0f}%)")
        except ValueError:
            pass
    pair = state.get("pair", "")
    if pair and pair != "0":
        bits.append(f"(match to previous presses {pair})")
    return " ".join(bits)


def main():
    tty = sys.stdout.isatty()
    last = None
    try:
        while True:
            line = format_line(read_guide())
            if line != last:
                if tty:
                    sys.stdout.write("\r\033[K" + line)
                else:
                    print(line)
                sys.stdout.flush()
                last = line
            time.sleep(0.2)
    except KeyboardInterrupt:
        if tty:
            sys.stdout.write("\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
