#!/usr/bin/env python3
"""Convert GXFP5120 content frames into raw 16-bit frames for AlgoChicago.

Usage: convert-caps.py SRC_DIR OUT_DIR

Each capNNN.content.bin is 8 bytes of header and then 5120 12-bit samples,
packed 4 samples per 6 bytes.  The unpacked order (index = x*64 + y, 80 x 64)
is already the vendor's 64-wide, 80-tall raw order; the Linux driver only
transposes it for display.  So each output file is the 5120 samples zero
extended to 16-bit little-endian: 10240 bytes.

Prints one line of statistics per frame so a finger-off frame (ImageBase,
high mean) can be picked as the base.
"""
import glob
import os
import sys

import numpy as np

RAW_BYTES = 64 * 80 * 2


def unpack(path):
    data = open(path, "rb").read()
    c = np.frombuffer(data, dtype=np.uint8, count=5120 // 4 * 6, offset=8)
    c = c.reshape(-1, 6).astype(np.int32)
    px = np.empty((c.shape[0], 4), dtype=np.int32)
    px[:, 0] = ((c[:, 0] & 0xF) << 8) | c[:, 1]
    px[:, 1] = (c[:, 3] << 4) | (c[:, 0] >> 4)
    px[:, 2] = ((c[:, 5] & 0xF) << 8) | c[:, 2]
    px[:, 3] = (c[:, 4] << 4) | (c[:, 5] >> 4)
    return px.reshape(-1)[:5120]


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    os.makedirs(dst, exist_ok=True)
    files = sorted(glob.glob(os.path.join(src, "cap*.content.bin")))
    if not files:
        print("no cap*.content.bin in", src)
        return 1
    for f in files:
        name = os.path.basename(f).replace(".content.bin", "")
        px = unpack(f)
        raw = np.minimum(px, 0xFFF).astype("<u2")
        out = os.path.join(dst, name + ".raw")
        raw.tofile(out)
        assert os.path.getsize(out) == RAW_BYTES
        print(f"{name}  mean={px.mean():7.1f}  std={px.std():6.1f}  "
              f"min={px.min():5d}  max={px.max():5d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
