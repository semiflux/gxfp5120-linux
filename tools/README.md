# Tools

Optional utilities and hardware bring-up sources. None of these are needed for
normal driver use; they are provided for investigation and recovery.

- `gxfp-guide.py` — terminal finger-position guide for enrolment (see README).
- `psk/` — extract a PSK sealed by the Windows driver
  (`psk-unseal-windows.ps1`, `unseal-psk.py`) for dual boot or restoring the
  original key.
- `bringup/` — standalone C/Python probes used during protocol and image
  development (spidev + GPIO only). Experimental; read the source before use.
- `algo-oracle/` — reference harness that runs the vendor `AlgoChicago.dll`
  matcher under Wine (the DLL is not included).
- `analyse-caps.py`, `layouts.py` — offline analysis of captured content
  frames.

Raw `/dev/mem`, MMIO and EC-RAM scripts are intentionally not included: those
methods can hard-freeze this laptop. Use only the spidev transport.
