#!/usr/bin/env python3
"""Analyse captured GXFP5120 content frames.

Decodes capNNN.content.bin exactly as gx_img_decode_content() does
(6->4 unpack, display orientation) and reports, per frame and per pair:

  * mean / std / min / max, and the high-pass ("ridge") std
  * best-aligned normalised cross-correlation (NCC) on the high-passed
    image, searched over +-SHIFT px, per pair

The pair NCC is the number that decides the open question: if two presses
of the same finger, aligned, do not correlate on the ridge band, the
problem is upstream of the matcher (imaging / exposure), not in it.

Usage: analyse-caps.py DIR [DIR...]
"""
import sys
import os
import glob
import itertools

import numpy as np

W, H = 80, 61
HEAD = 8
SHIFT = 6  # +- px alignment search


def decode(path):
    raw = open(path, "rb").read()
    n = (len(raw) - HEAD) // 6
    c = np.frombuffer(raw, dtype=np.uint8, count=n * 6, offset=HEAD)
    c = c.reshape(n, 6).astype(np.int32)
    px = np.empty((n, 4), dtype=np.int32)
    px[:, 0] = ((c[:, 0] & 0xF) << 8) | c[:, 1]
    px[:, 1] = (c[:, 3] << 4) | (c[:, 0] >> 4)
    px[:, 2] = ((c[:, 5] & 0xF) << 8) | c[:, 2]
    px[:, 3] = (c[:, 4] << 4) | (c[:, 5] >> 4)
    px = px.reshape(-1)          # wire order: index = x*64 + y
    wire = px[: 80 * 64].reshape(80, 64).astype(np.float64)  # [x][y]
    return wire[:, 3:64].T                                  # [y][x] -> 61x80


def highpass(img):
    """Subtract a 3x3 box mean: keeps ridge-scale detail, kills shading and
    the per-row offsets that the wire layout can introduce."""
    k = np.ones((3, 3)) / 9.0
    p = np.pad(img, 1, mode="edge")
    sm = sum(k[i, j] * p[i:i + img.shape[0], j:j + img.shape[1]]
             for i in range(3) for j in range(3))
    return img - sm


def ncc(a, b):
    a = a - a.mean()
    b = b - b.mean()
    d = np.sqrt((a * a).sum() * (b * b).sum())
    return 0.0 if d == 0 else float((a * b).sum() / d)


def best_ncc(ha, hb):
    """Max NCC over translations of hb."""
    best, arg = -1.0, (0, 0)
    h, w = ha.shape
    for dy in range(-SHIFT, SHIFT + 1):
        for dx in range(-SHIFT, SHIFT + 1):
            ys, ye = max(0, dy), min(h, h + dy)
            xs, xe = max(0, dx), min(w, w + dx)
            if ye - ys < h - 2 * SHIFT or xe - xs < w - 2 * SHIFT:
                continue
            v = ncc(ha[ys:ye, xs:xe], hb[ys - dy:ye - dy, xs - dx:xe - dx])
            if v > best:
                best, arg = v, (dy, dx)
    return best, arg


def main():
    dirs = sys.argv[1:] or ["/var/lib/gxfp5120/dump"]
    files = sorted(f for d in dirs for f in glob.glob(os.path.join(d, "cap*.content.bin")))
    if not files:
        print("no frames found")
        return 1

    imgs, hps, names = [], [], []
    print(f"{'frame':<12} {'mean':>7} {'std':>7} {'min':>6} {'max':>6} {'hp-std':>7}")
    for f in files:
        img = decode(f)
        hp = highpass(img)
        imgs.append(img)
        hps.append(hp)
        names.append(os.path.basename(f).replace(".content.bin", ""))
        print(f"{names[-1]:<12} {img.mean():7.1f} {img.std():7.1f} "
              f"{img.min():6.0f} {img.max():6.0f} {hp.std():7.2f}")

    print("\npairwise: raw NCC | aligned high-pass NCC (shift)")
    for i, j in itertools.combinations(range(len(files)), 2):
        v, (dy, dx) = best_ncc(hps[i], hps[j])
        print(f"{names[i]}-{names[j]:<12} {ncc(imgs[i], imgs[j]):+6.2f} | {v:+6.2f}  ({dy:+d},{dx:+d})")

    # Remove the component common to every frame (the sensor's own fixed
    # pattern, which is present whether or not a finger is on the glass) and
    # correlate what is left. Real ridge detail must show up here; fixed
    # pattern cannot, because it was subtracted.
    stack = np.stack(imgs)
    norm = np.stack([(i - i.mean()) / (i.std() + 1e-9) for i in stack])
    fpn = norm.mean(axis=0)
    resid = [highpass(i - fpn * i.std()) for i, i, _ in zip(norm, stack, names)]

    print("\nafter removing the common fixed pattern (finger detail only):")
    for i, j in itertools.combinations(range(len(files)), 2):
        v, sh = best_ncc(resid[i], resid[j])
        print(f"{names[i]}-{names[j]:<12} {v:+6.2f}  ({sh[0]:+d},{sh[1]:+d})")

    print(f"\nfixed pattern: {fpn.std():.1f}  frame-to-frame detail: "
          f"{np.stack(hps).std():.2f}  residual detail: "
          f"{np.stack(resid).std():.2f}")

    if "--png" in sys.argv:
        out = sys.argv[sys.argv.index("--png") + 1]
        os.makedirs(out, exist_ok=True)
        try:
            from PIL import Image
        except ImportError:
            print("PIL not available, no PNGs written")
            return 0
        for name, img in zip(names, imgs):
            a = img - img.min()
            a = 255.0 * a / max(a.max(), 1.0)
            Image.fromarray(a.astype(np.uint8)).resize(
                (W * 8, H * 8), Image.NEAREST).save(f"{out}/{name}.png")
        print(f"wrote PNGs to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
