# PSK extraction tools

These scripts recover the sensor's 32-byte pre-shared key (PSK) sealed by the
Windows driver. The Linux driver provisions its own PSK on first open, so these
scripts are only needed to reuse the original key (dual boot or restoring
Windows compatibility).

1. Run `psk-unseal-windows.ps1` in Windows PowerShell. It writes
   `%USERPROFILE%\psk_raw32.bin`.
2. Alternatively, run `unseal-psk.py` on Linux against a mounted Windows
   partition. It asks for the Windows account password locally and writes
   `psk_raw32.bin` (mode 0600).
3. Place the 32-byte key on Linux as `/etc/gxfp5120/psk.bin` (root, mode 0600).
   To write that key back to a sensor that has a different key, set
   `GXFP5120_PROVISION_PSK=/etc/gxfp5120/psk.bin` for one open.

Never commit or share a key file.
