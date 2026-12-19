/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * GXFP5120 — image pipeline: 6->4 unpack, display orientation, wire-row
 * banding removal, bilinear upscale.
 */
#include "gxfp5120.h"

#include <math.h>
#include <string.h>

void
gx_img_decode_content (const uint8_t content[GX_IMG_CONTENT_LEN],
                       double *out)
{
    /* content = 8B header (20 0a 1e 00 ...) + 7680B = 5120 px 12-bit */
    double px[GX_IMG_PIXELS_RAW];
    int n = 0;

    for (int i = 8; i + 5 < GX_IMG_CONTENT_LEN && n < GX_IMG_PIXELS_RAW; i += 6) {
        const uint8_t *c = content + i;
        px[n++] = ((c[0] & 0xf) << 8) | c[1];
        px[n++] = (c[3] << 4) | (c[0] >> 4);
        px[n++] = ((c[5] & 0xf) << 8) | c[2];
        px[n++] = (c[4] << 4) | (c[5] >> 4);
    }

    /* display orientation: disp[y*80+x] = wire[x*64+y];
     * drop the first 3 marker rows -> 80x61 */
    for (int y = 3; y < 64; y++)
        for (int x = 0; x < 80; x++)
            out[(y - 3) * GX_IMG_W + x] = px[x * 64 + y];
}

double
gx_img_std (const double *img, int n)
{
    double m = 0, v = 0;
    int i;

    for (i = 0; i < n; i++)
        m += img[i];
    m /= n;
    for (i = 0; i < n; i++) {
        double d = img[i] - m;
        v += d * d;
    }
    return sqrt (v / n);
}

double
gx_img_min (const double *img, int n)
{
    double m = img[0];

    for (int i = 1; i < n; i++)
        if (img[i] < m)
            m = img[i];
    return m;
}

static int
cmp_dbl (const void *a, const void *b)
{
    double da = *(const double *) a, db = *(const double *) b;
    return (da > db) - (da < db);
}

void
gx_img_deband (double *img, int w, int h)
{
    double buf[512];

    /* per-row then per-column median subtraction; kills the strong
     * per-wire-row stripe pattern present in every capture. */
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++)
            buf[x] = img[(gsize) y * w + x];
        qsort (buf, w, sizeof (double), cmp_dbl);
        double m = buf[w / 2];
        for (int x = 0; x < w; x++)
            img[(gsize) y * w + x] -= m;
    }
    for (int x = 0; x < w; x++) {
        for (int y = 0; y < h; y++)
            buf[y] = img[(gsize) y * w + x];
        qsort (buf, h, sizeof (double), cmp_dbl);
        double m = buf[h / 2];
        for (int y = 0; y < h; y++)
            img[(gsize) y * w + x] -= m;
    }
}

double *
gx_img_upscale (const double *src, int sw, int sh, int scale,
                int *out_w, int *out_h)
{
    if (scale <= 1) {
        double *cpy = g_memdup2 (src, sizeof (double) * sw * sh);
        *out_w = sw;
        *out_h = sh;
        return cpy;
    }

    int dw = sw * scale, dh = sh * scale;
    double *out = g_malloc (sizeof (double) * dw * dh);

    for (int y = 0; y < dh; y++) {
        double fy = (y + 0.5) * sh / dh - 0.5;
        int y0 = (int) floor (fy);
        double wy = fy - y0;
        int y1 = CLAMP (y0 + 1, 0, sh - 1);
        y0 = CLAMP (y0, 0, sh - 1);
        for (int x = 0; x < dw; x++) {
            double fx = (x + 0.5) * sw / dw - 0.5;
            int x0 = (int) floor (fx);
            double wx = fx - x0;
            int x1 = CLAMP (x0 + 1, 0, sw - 1);
            x0 = CLAMP (x0, 0, sw - 1);
            out[(gsize) y * dw + x] =
                src[y0 * sw + x0] * (1 - wx) * (1 - wy) +
                src[y0 * sw + x1] * wx * (1 - wy) +
                src[y1 * sw + x0] * (1 - wx) * wy +
                src[y1 * sw + x1] * wx * wy;
        }
    }
    *out_w = dw;
    *out_h = dh;
    return out;
}

/* Separable box mean with edge clamping (radius r px). */
static void
box_mean (const double *src, double *dst, int w, int h, int r)
{
    double *tmp = g_malloc (sizeof (double) * w * h);
    int n = 2 * r + 1;

    for (int y = 0; y < h; y++) {
        const double *row = src + (gsize) y * w;
        double sum = 0;

        for (int k = -r; k <= r; k++)
            sum += row[CLAMP (k, 0, w - 1)];
        tmp[(gsize) y * w] = sum / n;
        for (int x = 1; x < w; x++) {
            sum += row[CLAMP (x + r, 0, w - 1)];
            sum -= row[CLAMP (x - 1 - r, 0, w - 1)];
            tmp[(gsize) y * w + x] = sum / n;
        }
    }
    for (int x = 0; x < w; x++) {
        double sum = 0;

        for (int k = -r; k <= r; k++)
            sum += tmp[(gsize) CLAMP (k, 0, h - 1) * w + x];
        dst[x] = sum / n;
        for (int y = 1; y < h; y++) {
            sum += tmp[(gsize) CLAMP (y + r, 0, h - 1) * w + x];
            sum -= tmp[(gsize) CLAMP (y - 1 - r, 0, h - 1) * w + x];
            dst[(gsize) y * w + x] = sum / n;
        }
    }
    g_free (tmp);
}

/* Ridge-band filter: twice a 3x3 box (a 5x5 triangular low-pass) minus
 * the 9x9 box of that. The sensor's ridges repeat every ~9.5 px and the
 * fixed-pattern lattice every ~4 px, so this keeps the ridge phase and
 * costs the lattice about 20 dB. This is the band the matcher compares. */
void
gx_img_ridge_filter (double *img, int w, int h)
{
    gsize n = (gsize) w * h;
    double *a = g_malloc (sizeof (double) * n);
    double *b = g_malloc (sizeof (double) * n);

    box_mean (img, a, w, h, 1);
    box_mean (a, b, w, h, 1);
    box_mean (b, a, w, h, 4);
    for (gsize i = 0; i < n; i++)
        img[i] = b[i] - a[i];
    g_free (a);
    g_free (b);
}

/* How much of the sensor strip carries ridge pattern, and which side is
 * missing. Windows answers the same question with min_image_coverage and
 * then draws an overlay tip (enroll_overlay_tip_start/step/end) pointing the
 * user at the empty part; libfprint has no such channel, so the driver
 * publishes this and tools/gxfp-guide.py shows it. */
double
gx_img_coverage (const double *img, int w, int h, char *hint, size_t hint_len)
{
    enum { BS = 10 };
    int bcols = w / BS, brows = h / BS;
    double *rowc, *colc;
    double gstd, vthr, cov;
    int nb = 0, filled = 0;

    if (bcols < 2 || brows < 2)
        return 0.0;

    /* block variance is compared against the frame's own contrast so the
     * measure survives the sensor's gain changes */
    gstd = gx_img_std (img, w * h);
    vthr = gstd * 0.35;
    vthr *= vthr;

    rowc = g_malloc0 (sizeof (double) * brows);
    colc = g_malloc0 (sizeof (double) * bcols);

    for (int by = 0; by < brows; by++) {
        for (int bx = 0; bx < bcols; bx++) {
            double sum = 0, sum2 = 0;

            for (int y = 0; y < BS; y++) {
                const double *row = img + (gsize) (by * BS + y) * w + bx * BS;

                for (int x = 0; x < BS; x++) {
                    sum += row[x];
                    sum2 += row[x] * row[x];
                }
            }
            double n = BS * BS;
            double var = sum2 / n - (sum / n) * (sum / n);

            nb++;
            if (var > vthr) {
                filled++;
                rowc[by] += 1.0;
                colc[bx] += 1.0;
            }
        }
    }

    cov = nb ? (double) filled / nb : 0.0;

    if (hint && hint_len) {
        int qy = brows / 4 ? brows / 4 : 1;   /* edge quarter bands */
        int qx = bcols / 4 ? bcols / 4 : 1;
        double top = 0, bot = 0, left = 0, right = 0;

        for (int i = 0; i < qy; i++) {
            top += rowc[i];
            bot += rowc[brows - 1 - i];
        }
        for (int i = 0; i < qx; i++) {
            left += colc[i];
            right += colc[bcols - 1 - i];
        }
        top /= qy * bcols;
        bot /= qy * bcols;
        left /= qx * brows;
        right /= qx * brows;

        const char *worst = "move-up";
        double wc = top;

        if (bot < wc) { wc = bot; worst = "move-down"; }
        if (left < wc) { wc = left; worst = "move-left"; }
        if (right < wc) { wc = right; worst = "move-right"; }
        /* no advice when every side is about as covered as the whole: the
         * finger is simply not there, which is the press gate's business */
        g_strlcpy (hint, (wc < cov * 0.75) ? worst : "press", hint_len);
    }

    g_free (rowc);
    g_free (colc);
    return cov;
}
