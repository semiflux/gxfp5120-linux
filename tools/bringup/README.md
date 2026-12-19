# Bring-up and analysis tools

Standalone C and Python tools used to explore and validate the GXFP5120
protocol and image pipeline. They are not part of the installed driver and are
provided without support. All C tools talk to the sensor through `/dev/spidevX.Y`
and a GPIO line; none use `/dev/mem` or raw MMIO.

The header comment in each source file gives build and usage details. Typical
build command:

```sh
gcc -O2 -Wall -o cc-cap cc-cap.c -lcrypto
```

- Initialisation and transport probes: `cc-scan.c`, `cc-drain.c`, `cc-init.c`,
  `cc-init2.c`, `cc-irqread.c`, `cc-first-contact.c`, `cc-tlsreplay.c`,
  `cc-touch.c`, `cc-sweep.c`
- Session and image tools: `cc-cap.c`, `cc-imageread.c`, `cc-bigread.c`,
  `cc-capture.c`, `cc-bg.c`, `cc-fing2.c`
- Helpers: `gpio-scan.c` (find the data-ready GPIO line), `gxfp-match.c`
  (offline matcher harness), `spi-contact.c`, `spi-contact2.c`,
  `spi-fwtest.c`, `spi-probe.c`
- Analysis scripts: `analyze-imageread.py`, `decode-cap.py`, `fp-live4.py`,
  `matcher-sift.py`

Some tools need a PSK file (`/etc/gxfp5120/psk.bin` or a local key file) and
the sensor configuration frame. Raw `/dev/mem` and EC-RAM scripts are
intentionally not included.
