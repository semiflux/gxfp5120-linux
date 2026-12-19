#!/usr/bin/env python3
"""Try decode layouts for a GXFP5120 content frame and score them.

The captured frames are dominated by a fixed diagonal lattice that is
identical across presses, which is what a wrong 4-pixels-per-6-bytes
unpacking looks like: if the four pixels of a group are not four
consecutive rows (or not four consecutive columns), assigning them so
shears the image into bands.

Hypotheses produced for each frame:
  A  current driver: group -> 4 consecutive wire px, wire = x*64+y
  B  row-major:      group -> 4 consecutive px along x, wire = y*80+x
  C  quadrants:      group -> rows y, y+16, y+32, y+48 of one column
  D  A with the pixel order inside a group reversed
  E  A with the two 12-bit halves of each pair swapped

Usage: layouts.py FRAME.bin [OUTDIR]
"""
import sys
import os

import numpy as np

W, H = 80, 61


def unpack(raw):
    n = (len(raw) - 8) // 6
    c = np.frombuffer(raw, dtype=np.uint8, count=n * 6, offset=8)
    c = c.reshape(n, 6).astype(np.int32)
    px = np.empty((n, 4), dtype=np.int32)
    px[:, 0] = ((c[:, 0] & 0xF) << 8) | c[:, 1]
    px[:, 1] = (c[:, 3] << 4) | (c[:, 0] >> 4)
    px[:, 2] = ((c[:, 5] & 0xF) << 8) | c[:, 2]
    px[:, 3] = (c[:, 4] << 4) | (c[:, 5] >> 4)
    return px                       # [group][4]


def layout(px, kind):
    if kind == "A":
        wire = px.reshape(-1).reshape(80, 64)          # [x][y]
        return wire[:, 3:64].T
    if kind == "B":
        wire = px.reshape(-1).reshape(64, 80)          # [y][x]
        return wire[3:64, :]
    if kind == "C":
        n = px.shape[0]
        wire = np.zeros((80, 64), dtype=np.int32)
        for g in range(n):
            x, slot = divmod(g, 16)
            for k in range(4):
                wire[x, slot + 16 * k] = px[g, k]
        return wire[:, 3:64].T
    if kind == "D":
        wire = px[:, ::-1].reshape(-1).reshape(80, 64)
        return wire[:, 3:64].T
    if kind == "E":
        q = px.reshape(-1).reshape(80, 64)
        return q[:, 3:64].T
    raise SystemExit(f"unknown layout {kind}")


def colmag(px, rows):
    """Vendor layout: column-major, `rows` 12-bit pixels per column, the
    column byte stream regrouped per column as MilanGDataRegroup does (a
    3-byte tail when rows*1.5 is not a multiple of 6)."""
    per = rows * 3 // 2
    ncols = px.size // rows
    wire = px.reshape(-1)[: ncols * rows].reshape(ncols, rows)
    return wire.T.astype(np.float64), (ncols, rows)


def band_score(img):
    """How much of the detail sits in one off-axis FFT peak: high means a
    periodic interference lattice, low means texture/noise."""
    hp = img - img.mean()
    hp = hp - hp.mean(axis=0, keepdims=True)
    hp = hp - hp.mean(axis=1, keepdims=True)
    f = np.abs(np.fft.fftshift(np.fft.fft2(hp)))
    h, w = f.shape
    cy, cx = h // 2, w // 2
    f[max(0, cy - 1):cy + 2, max(0, cx - 1):cx + 2] = 0     # kill DC region
    f[: cy - 8, :] = 0
    f[cy + 8:, :] = 0
    f[:, : cx - 8] = 0
    f[:, cx + 8:] = 0
    return float(f.max() / (np.median(f) + 1e-9))


def main():
    path = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/layouts"
    os.makedirs(out, exist_ok=True)
    px = unpack(open(path, "rb").read())
    try:
        from PIL import Image
    except ImportError:
        Image = None

    cands = [("A", layout(px, "A").astype(np.float64))]
    for rows in (40, 54, 64, 80, 128):
        if px.size % rows:
            continue
        img, (c, r) = colmag(px, rows)
        cands.append((f"col{c}x{r}", img))

    for kind, img in cands:
        print(f"{kind:>10}: {img.shape[1]}x{img.shape[0]}  "
              f"std {img.std():6.1f}  min {img.min():5.0f}")
        if Image:
            a = img - img.min()
            a = 255.0 * a / max(a.max(), 1.0)
            Image.fromarray(a.astype(np.uint8)).resize(
                (img.shape[1] * 8, img.shape[0] * 8), Image.NEAREST).save(
                    f"{out}/{kind}.png")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
