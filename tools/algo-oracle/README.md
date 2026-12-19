# algo-oracle — run the vendor matcher under Wine

This is a test tool, not part of the driver. It loads the vendor's
`AlgoChicago.dll` under Wine and feeds it our captured frames. The goal is
to have the vendor engine as a reference for questions our own matcher cannot
settle (image quality, stored views, match scores).

The DLL is a vendor binary. It is not in this repository. Copy it to the
working directory before a run, or set `ALGO_DLL` to its path.

## What it does

`algo_oracle.exe` calls the same sequence the Windows `EngineAdapter.dll` uses
for this sensor (64 wide × 80 tall, the Chicago engine):

```
LoadLibrary(AlgoChicago.dll)
getAlgorithmVersion
ppp_param_init(12)
preprocess_init_calidata
preprocess_save_calidata        (optional dump)
preprocessor_init(base frame)   (base = one finger-off frame)
preprocess_set_mode(1)
for each frame:
    preprocessor(frame) -> quality, coverage, enhanced image
enrolStart / enrolAddImage      (gallery frames)
enrolGetTemplate
identifytemplate(gallery, probe)
```

`identifytemplate` is the reliable compare call. The full `identifyImage`
(EngineAdapter) path returns `idx=-1 score=-4` even when a frame is compared
with itself, so the tool prints that line for information only.

## Capture frames

`convert-caps.py` turns `/var/lib/gxfp5120/dump/capNNN.content.bin` into the
raw 16-bit frames the DLL expects. The unpacked 5120 12-bit words are already
in the vendor's 64-wide, 80-tall order; the Linux driver transposes them only
for display.

```
python3 convert-caps.py /var/lib/gxfp5120/dump /tmp/algo-oracle-run/raw
```

Finger-off frames have a mean near 1900; finger frames are near 700–850. Use
one finger-off frame as the base.

## Build and run

Needs `wine`, a Windows x86-64 C compiler, and the DLL. Two ways to build:

- native cross compiler: `x86_64-w64-mingw32-gcc`
- clang with a MinGW sysroot: set `MINGW_ROOT` to the directory that holds
  `x86_64-w64-mingw32/include`, `x86_64-w64-mingw32/lib` and
  `lib/gcc/x86_64-w64-mingw32/*/libgcc.a`

```
./run.sh ver
./run.sh run raw/cap001.raw 1 raw/cap005.raw raw/cap005.raw raw/cap006.raw
```

`run <base> <ngal> <frames...>`: first `ngal` frames build the gallery
template; the rest are probes.

## Validation notes

- The DLL loads under Wine 11.23 and reports `Milan_v_3.02.00.15` (the Chicago
  binary carries the Milan version string).
- On all 73 dumps: finger-off frames give `q=0 cov=0`; finger frames give
  `q=8..32`, `cov=58..100`. The vendor preprocessor accepts our raw layout.
- `cap005` (gallery) matches itself and `cap006` by `identifytemplate`;
  `cap007` does not match. That agrees with the driver's own gate on the same
  enrolment session.
- Wrong-finger captures (caps 013–026): `cap013` matches
  `cap014` (same press); the other presses do not match a one-frame gallery,
  which is expected for this tiny strip without a multi-view template.
