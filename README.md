# GXFP5120 — Linux driver for the Goodix "Milan" fingerprint sensor (ITE EC)

libfprint driver for the fingerprint reader in Huawei MateBook laptops that use
the **Goodix GF3658 "Milan"** sensor behind an **ITE embedded controller**
(ACPI `GXFP5120`, solution string `GF_ITE_EC_20063_GF3658`, sensor firmware
`GF_ITE_EC_20066`).

Scope: the ITE-EC variant only. The MateBook D 15 (`BOD-WXX9`) is the tested
machine; the MateBook D 14 (2020) uses the same protocol. USB models and the
Nuvoton eSPI variant (`GXFP5130`) are not supported.

## Status

Validated on one machine (MateBook D 15 `BOD-WXX9`, Arch Linux, kernel 7.3.5):

- TLS session mount (`AE tls=1`) and PSK provisioning from Linux.
- Enrolment (`fprintd-enroll`, 12/12 accepted samples) and verification
  (`fprintd-verify`).
- ImageBase capture with FDT finger-off checks and Chicago calibration
  save/load.

Not validated or not implemented:

- PAM integration is not wired up on the test install.
- Reboot persistence after PSK rotation has not been re-tested.
- Identify with the Chicago matcher and the deferred ImageBase path (capture
  after finger lift) are untested.
- Template study (adding a good verify press to the template) is not wired; it
  needs an fprintd patch to save the updated print.
- No kernel or libfprint maintainer review. Thresholds are tuned on this unit.
- Only one laptop model has been tested.

## How it works

- **Transport** — the sensor sits on Intel GSPI1 (`PCI 00:1e.3`) behind the ITE
  embedded controller. Userspace talks to it through `/dev/spidev0.0` (mode 0,
  10 MHz) with one GPIO pulse per response parcel. The data-ready line differs
  per unit (`17` on the D 14, `279` on the D 15 `BOD-WXX9`); set it with
  `GXFP5120_GPIO_LINE`. Each `[bb f1]` read returns one parcel and must be paced
  by that pulse; polling without the pulse corrupts the stream.
- **Session** — TLS 1.2 pre-shared-key handshake per session
  (`TLS_PSK_WITH_AES_128_CBC_SHA256`, suite `0x00AE`), then the driver runs the
  per-press sequence (arm → finger-mode → image), with the sensor's FDT
  operating parameters read live from the device and locked per session.
- **Per-unit calibration** — the sensor's 64-byte OTP block carries the Tcode,
  FDT delta and FDT offset this unit was calibrated with. `GXFP5120_OTP=1`
  reads it, patches the config image (`cc90.hex`) and sends it again. The same
  delta is added to the FDT up base (`0x36` mode frame).
- **Images** — 12-bit 80×64 frames → 6→4 nibble decode. The raw content frame
  (8-byte header + 5120 12-bit pixels) is passed to the Chicago engine. The
  decoded 80×61 picture is used for the no-finger/contrast capture gates and
  the guide coverage estimate.
- **Matching** — the Chicago engine, ported to C from
  `berkekbgz/libfprint-goodix-spi` (LGPL, see `driver/gxfp5120/chicago/`). The
  no-finger ImageBase frame loads and rebases the saved calibration
  (`/var/lib/gxfp5120/chicago-calibration.bin`, override with
  `GXFP5120_CALIBRATION_FILE`) or creates a fresh one; the learned temporal
  gain is saved on close. ImageBase is taken at open only when FDT finger-off
  checks before and after the T0 frame pass; otherwise the driver captures it
  after the next finger lift. Each press passes through the preprocessor and
  feature finder; templates are stored in libfprint print data. Two frames are
  captured per press and the better score is kept.
- **Delivery** — a libfprint `FPI` driver (`gxfp5120`) integrated with
  `driver/apply.sh`, plus a udev rule (`driver/boot-bind/`) that binds `spidev`
  to the sensor at every boot.

## Per-device PSK

The sensor uses a 32-byte pre-shared key. If no key file is present at open,
the driver generates 32 random bytes, wraps them in the 102-byte whitebox
container expected by the MCU (`driver/gxfp5120/gxfp5120-wb.c`), writes the
record with production command `0xe0` to `0xbb010003`, reads back the MCU hash
(`0xe4` / `0xbb020003`) to check `SHA256(WB)`, and completes the TLS handshake
with the new key. Only after that succeeds does it save the plaintext key to
`/var/lib/gxfp5120/psk.bin` (root, mode 0600).

Key lookup order: `$GXFP5120_PSK`, `/etc/gxfp5120/psk.bin`,
`/var/lib/gxfp5120/psk.bin`. To rotate or restore a key, point
`GXFP5120_PROVISION_PSK` at a 32-byte key file; the driver writes that key's
whitebox to the sensor and uses it for the mount.

Provisioning replaces the key stored inside the sensor. A Windows installation
on the same machine will no longer match the reader until it provisions its own
key. Never commit or share a key file. The scripts in `tools/psk/` can extract a
key sealed by Windows if it is needed for dual boot or restoring the original
key.

## Install (summary)

Full instructions: `driver/README-BUILD.md`.

1. No PSK extraction is needed: the driver provisions a key on first open. Place
   an existing key at `/etc/gxfp5120/psk.bin` only to reuse one.
2. `driver/apply.sh build/libfprint-1.94.100` → meson/ninja build →
   `sudo meson install -C _b --no-rebuild`, `sudo ldconfig`.
3. `sudo driver/boot-bind/install.sh` — spidev auto-bind at every boot, plus
   `cc90.hex` placement and the fprintd sandbox drop-in.
4. Wire PAM. This is distro-specific; `pam-auth-update` is Debian/Ubuntu only:
   - Debian/Ubuntu: `sudo pam-auth-update`, enable the fingerprint profile.
   - Arch: add `auth sufficient pam_fprintd.so` to `/etc/pam.d/sudo` before the
     `system-auth` include, so a good finger short-circuits and the password
     still works. For the Plasma lock screen enable the authenticator in
     `~/.config/kscreenlockerrc`:
     ```ini
     [Authenticators]
     Fingerprint=true
     ```
     kscreenlocker ships the PAM service as `/usr/lib/pam.d/kde-fingerprint`
     (Plasma 6.3+). Do not install `fingerprint-gui`: it is unmaintained and
     ships its own daemon and PAM module, which conflicts with fprintd.
5. `fprintd-enroll` / `fprintd-verify` (or System Settings → Users on KDE).

## Guided enrolment

libfprint does not expose the finger-position hint that the vendor UI uses.
The driver writes the current state and move hint to `/run/gxfp5120/guide`
(atomically replaced), and `tools/gxfp-guide.py` prints it in a terminal:

```sh
sudo python3 tools/gxfp-guide.py    # keep this open
fprintd-enroll                      # in another terminal
```

| key | meaning |
|---|---|
| `state` | `enroll`, `verify` or `idle` |
| `stage`, `stages` | progress, matching the client output |
| `hint` | `press`, `hold`, `move-up`, `move-down`, `move-left`, `move-right` |
| `coverage` | estimated fraction of the strip with ridge pattern |
| `pair` | reserved (currently 0) |

The direction comes from the vendor enrolment policy: twelve accepted samples,
position hints from the overlap score, up to eight tips, and no more than two
tips in the same direction in a row. The first tipped sample is saved and added
again after the next press. Each press must pass the preprocessor and feature
finder. The coverage value is shown and logged only and does not gate a sample.
If the arrows point the wrong way on a given panel, set `GXFP5120_GUIDE_FLIP=1`
when starting the window. `GXFP5120_GUIDE_FILE` relocates the file; nothing in
the biometric path depends on it existing.

## Repository layout

| path | contents |
|---|---|
| `driver/gxfp5120/` | libfprint driver sources (transport, TLS, provisioning, image pipeline, matcher) |
| `driver/boot-bind/` | boot-time spidev bind, udev rule, installer, fprintd drop-in |
| `driver/apply.sh`, `driver/patch_meson.py` | integration into a libfprint source tree |
| `driver/README-BUILD.md` | build, install, runtime files and environment variables |
| `tools/gxfp-guide.py` | terminal finger guide fed by `/run/gxfp5120/guide` |
| `tools/psk/` | Windows PSK extraction scripts (optional, for dual boot) |
| `tools/bringup/` | standalone protocol, image and analysis tools (experimental) |
| `tools/algo-oracle/` | vendor matcher reference harness for Wine (DLL not included) |
| `LICENSE` | LGPL-2.1 |

## Safety note

Use only the spidev transport. The tools under `tools/bringup/` use spidev and
GPIO only. Raw `/dev/mem` or EC/MMIO probes can hard-freeze this laptop; do not
use them.

## Credits and licensing

- Unless a file states otherwise, all code and scripts in this repository are
  **LGPL-2.1-or-later** (see `LICENSE`). Helper scripts in `tools/` are covered
  by this statement.
- The Chicago matcher (`driver/gxfp5120/chicago/`,
  `driver/gxfp5120/common/goodix-crc.c`) comes from
  **berkekbgz/libfprint-goodix-spi** (LGPL); those files keep their original
  copyright notices. The older SigFM matcher (`driver/gxfp5120/goodix_sift.c`,
  `driver/gxfp5120/fastbrief/`) is derived from libfprint/mb13-godsquantum and
  is no longer used on the finger path.
- `driver/gxfp5120/cc90.hex` is the sensor configuration image sent with
  protocol command `0x90`. The driver patches three fields from the OTP before
  sending it. It contains data only, with no code, keys or per-device secrets.
- Prior work: goodix-fp-dump, gxfp5130-linux, sigfrodr-goodixtls, mbd14.
- Not affiliated with Goodix or Huawei. Provided with no warranty.
