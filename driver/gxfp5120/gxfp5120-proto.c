/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * GXFP5120 — session mount, PSK provisioning, FDT finger gating, capture,
 * decryption and feature extraction.
 */
#include "gxfp5120.h"
#include "goodix_sift.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Primary path is the fprintd StateDirectory (writable inside the service
 * sandbox; /tmp is private there). Fallback keeps manual-run compatibility. */
/* TLS session cache. Kept OUT of /var/lib/fprint: fprintd scans that
 * directory for per-user subdirs and probed the file as a username. */
#define GX_SESSION_FILE "/var/lib/gxfp5120/tls-session.txt"
#define GX_SESSION_FILE_ALT "/tmp/gxfp-session.txt"
#define GX_FDT_FRAME_HEX "a01200b2360f000901b0b0c0c0a7a7b9b9aeaebebee3"
/* FDT polarity: a finger *lowers* the six raw values (port notes: clear
 * ~0x160s -> press ~0x090s). This unit idles near 0x0f0, so the absolute
 * 0x120 threshold in the notes reads "finger" with nothing on the sensor.
 * Calibrate the clear baseline and require a real drop instead. */
#define GX_FDT_FINGER_DROP 0x30   /* press = mean < clear - 0x30 */
#define GX_FDT_FINGER_MEAN 0x120  /* fallback threshold before calibration */
#define GX_GATE_STD 25.0
#define GX_MIN_KEYPOINTS 40

/* ---- small helpers ---- */

static size_t
hex2bin (const char *h, uint8_t *out, size_t max)
{
    size_t n = 0;
    for (const char *p = h; p[0] && p[1]; p += 2) {
        unsigned v;
        if (n >= max || sscanf (p, "%2x", &v) != 1)
            break;
        out[n++] = (uint8_t) v;
    }
    return n;
}

static size_t
build_ae_frame (uint8_t fr[16])
{
    /* mcu-state query MUST carry a live ms timestamp:
     * a0 09 00 a9 | af 06 00 | 55 <ms LE16> 00 00 | csum */
    uint16_t ts = (uint16_t) ((gx_now_us () / 1000) & 0xffff);
    uint8_t inner[9];

    inner[0] = 0xaf; inner[1] = 0x06; inner[2] = 0x00;
    inner[3] = 0x55;
    inner[4] = (uint8_t) (ts & 0xff);
    inner[5] = (uint8_t) (ts >> 8);
    inner[6] = 0; inner[7] = 0;
    inner[8] = (uint8_t) (0xAA - 0xaf - 0x06 - 0x00 - 0x55 - inner[4] - inner[5]);
    fr[0] = 0xa0; fr[1] = 0x09; fr[2] = 0x00;
    fr[3] = (uint8_t) ((0xa0 + 0x09) & 0xff);
    memcpy (fr + 4, inner, 9);
    return 13;
}

static gboolean
check_cancel (GxDev *d, GError **error)
{
    if (g_atomic_int_get (&d->cancelled)) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "cancelled");
        return TRUE;
    }
    return FALSE;
}

/* ---- frame stream parser (as cc-cap parse_stream) ---- */

/* GXFP5120_TRACE=1 logs every parsed frame to the journal. Used to diagnose
 * handshake stalls without a serial console. */
static void
trace_frame (const uint8_t *f, size_t total)
{
    GString *s;

    if (!g_getenv ("GXFP5120_TRACE"))
        return;
    s = g_string_new (NULL);
    for (size_t k = 0; k < total && k < 32; k++)
        g_string_append_printf (s, "%02x", f[k]);
    g_debug ("rx %2zu B: %s%s", total, s->str, total > 32 ? " ..." : "");
    g_string_free (s, TRUE);
}

static void
parse_stream (GxDev *d, uint8_t *acc, size_t *accn)
{
    for (;;) {
        size_t i = 0, hit = 0;

        while (i + 4 <= *accn) {
            uint8_t b0 = acc[i];
            if ((b0 == 0xa0 || b0 == 0xb0 || b0 == 0xc0) &&
                ((b0 + acc[i + 1] + acc[i + 2]) & 0xff) == acc[i + 3]) {
                size_t total = 4 + (size_t) acc[i + 1] + ((size_t) acc[i + 2] << 8);

                /* While busy the sensor emits bare 4-byte keep-alive tokens
                 * (`a0 06 00 a6`, `a0 14 00 b4`, `b0 06 00 b6`, ...). A bare
                 * token is itself a valid frame header, so the parser would
                 * swallow the next frame's first bytes as its payload and
                 * desync (observed: it ate the `b0 34` head of the
                 * ClientHello and the `b0 55 00 05` Finished marker).
                 * A real frame's payload never starts with a well-formed
                 * frame header, so use that to spot the tokens. */
                if (i + 8 <= *accn) {
                    uint8_t p0 = acc[i + 4];
                    if ((p0 == 0xa0 || p0 == 0xb0 || p0 == 0xc0) &&
                        ((p0 + acc[i + 5] + acc[i + 6]) & 0xff) == acc[i + 7]) {
                        i += 4;         /* keep-alive token, skip it */
                        continue;
                    }
                }
                if (total >= 6 && total <= 65536 && i + total <= *accn) {
                    trace_frame (acc + i, total);
                    /* TLS alert: b0 07 00 b7 | 15 03 03 00 02 | level desc.
                     * Name it, so a rejected handshake is not an anonymous
                     * 11-byte rx line. 50 = decode_error, 40 = handshake
                     * failure, 51 = decrypt_error. */
                    if (total == 11 && acc[i + 4] == 0x15 && acc[i + 5] == 0x03) {
                        d->alert_seen = TRUE;
                        d->alert_desc = acc[i + 10];
                        g_debug ("mount: sensor alert %s(%u)%s",
                                 acc[i + 9] == 0x02 ? "fatal" : "warning",
                                 d->alert_desc,
                                 d->alert_desc == 50 ? " decode_error"
                                 : d->alert_desc == 40 ? " handshake_failure"
                                 : d->alert_desc == 51 ? " decrypt_error" : "");
                    }
                    if (!d->tls.ch_locked && total == 56 &&
                        acc[i + 4] == 0x16 && acc[i + 9] == 0x01) {
                        memcpy (d->tls.ch_msg, acc + i + 9, 47);
                        d->tls.ch_len = 47;
                        memcpy (d->tls.cr, acc + i + 9 + 6, 32);
                    }
                    if (d->tls.cke_len == 0 && total == 30 &&
                        acc[i + 4] == 0x16 && acc[i + 9] == 0x10) {
                        memcpy (d->tls.cke_msg, acc + i + 9, 21);
                        d->tls.cke_len = 21;
                    }
                    if (total == 24 && acc[i + 4] == 0x36 && acc[i + 5] == 0x11) {
                        memcpy (d->fdt_frame, acc + i, 24);
                        d->fdt_ok = TRUE;
                    }
                    /* chip-register reply: the REG class is type 0x8n; its
                     * payload is the requested bytes (checksum excluded) */
                    if (total >= 9 && (acc[i + 4] & 0xf0) == 0x80) {
                        size_t pl = (size_t) acc[i + 5] | ((size_t) acc[i + 6] << 8);

                        if (pl >= 1 && pl - 1 <= sizeof d->reg_reply) {
                            memcpy (d->reg_reply, acc + i + 7, pl - 1);
                            d->reg_reply_len = pl - 1;
                            d->reg_ok = TRUE;
                        }
                    }
                    /* OTP reply: the production/OTP read (device_action 6,
                     * cmd0 0x0a cmd1 3) answers on the 0xan class with the
                     * 64-byte block. Latched as "some 0xan frame of at least
                     * OTP size", because the reply class is the one detail
                     * not yet observed on this wire; the block's own CRCs
                     * decide whether it is really OTP. */
                    if (total >= 9 && (acc[i + 4] & 0xf0) == 0xa0) {
                        size_t pl = (size_t) acc[i + 5] | ((size_t) acc[i + 6] << 8);

                        if (pl >= 0x41 && pl - 1 <= sizeof d->otp_reply) {
                            memcpy (d->otp_reply, acc + i + 7, pl - 1);
                            d->otp_reply_len = pl - 1;
                            d->otp_reply_ok = TRUE;
                        }
                    }
                    /* production read reply (cmd 0xe4): latch the payload
                     * ([status?][tag LE32][len LE32][data]) for the PSK hash
                     * check after a production write */
                    if (total >= 9 && acc[i + 4] == 0xe4) {
                        size_t pl = (size_t) acc[i + 5] | ((size_t) acc[i + 6] << 8);

                        if (pl >= 33 && pl - 1 <= sizeof d->prod_reply) {
                            memcpy (d->prod_reply, acc + i + 7, pl - 1);
                            d->prod_reply_len = pl - 1;
                            d->prod_ok = TRUE;
                        }
                    }
                    if (total >= 28 && acc[i + 4] == 0xae && acc[i + 5] == 0x15)
                        d->ae_tls = (acc[i + 8] >> 1) & 1; /* payload[1] bit 0x02 */
                    if (d->exit_prefix_len && total >= d->exit_prefix_len &&
                        memcmp (acc + i, d->exit_prefix, d->exit_prefix_len) == 0)
                        d->exit_hit = TRUE;
                    memmove (acc, acc + i + total, *accn - i - total);
                    *accn -= i + total;
                    hit = 1;
                    break;
                }
            }
            i++;
        }
        if (!hit)
            break;
    }
}

/* One parcel per data interrupt, exactly as the Windows driver does it
 * (gfspi.dll: worker FUN_180017f90 -> read 0x100 bytes -> header check
 * FUN_180013034 -> frame length = u16@1 + 4, longer frames continue in the
 * following parcels).
 *
 * The EC hands out the parcel the sensor last delivered, starting at its first
 * byte; it is not a stream that can be re-read. Windows waits for the data
 * interrupt before each read. Our old code polled without waiting, so the
 * sensor kept writing while we read and every window was the same parcel
 * advanced by a few bytes; stitching windows then both duplicated and dropped
 * bytes (the sensor's 30-byte ClientKeyExchange came out as
 * `b0 1a 00 ca 15 10 00 00 11 ...` with its `16 03 03 00` record header
 * gone). That copy goes into the handshake transcript, so every Finished
 * verify_data derived from it is wrong and the sensor answers tls=0 even
 * though the PSK and the keys are correct.
 *
 * Header rule, from the binary: nibble of byte 0 is 0xa, 0xb or 0xc,
 * byte 3 == (byte0 + len_hi + len_lo) & 0xff, and len < 0x571c.
 */
static int
drain_read (GxDev *d, uint8_t *acc, size_t *accn, size_t acc_cap)
{
    uint8_t tx[260], rx[260];
    const uint8_t *p;
    size_t total;

    /* No interrupt, no new parcel. Whatever the EC would return now is the
     * parcel already consumed, or one the sensor is still writing. */
    if (gx_ec_wait_irq (&d->ec, 1) <= 0)
        return 0;

    memset (tx, 0, sizeof (tx));
    tx[0] = 0xbb; tx[1] = 0xf1;
    if (gx_ec_xfer (&d->ec, tx, rx, sizeof (tx)) < 0)
        return -1;
    p = rx + 4;

    /* Continuation of a frame longer than one parcel: the parcel carries the
     * next 256 raw bytes, no header. */
    if (d->rx_mid) {
        size_t n = d->rx_mid < 256 ? d->rx_mid : 256;

        if (*accn + n < acc_cap) {
            memcpy (acc + *accn, p, n);
            *accn += n;
            d->rx_mid -= n;
            if (!d->rx_mid)
                parse_stream (d, acc, accn);
        }
        return 0;
    }

    if (!(((p[0] & 0xf0) == 0xa0) || ((p[0] & 0xf0) == 0xb0) ||
          ((p[0] & 0xf0) == 0xc0)) ||
        ((p[0] + p[1] + p[2]) & 0xff) != p[3]) {
        g_debug ("mount: bad parcel head %02x %02x %02x %02x",
                 p[0], p[1], p[2], p[3]);
        return 0;
    }
    total = 4 + (size_t) p[1] + ((size_t) p[2] << 8);
    if (total > 256) {
        if (*accn + 256 < acc_cap) {
            memcpy (acc + *accn, p, 256);
            *accn += 256;
            d->rx_mid = total - 256;
        }
        return 0;
    }
    if (*accn + total >= acc_cap)
        return 0;
    memcpy (acc + *accn, p, total);
    *accn += total;
    parse_stream (d, acc, accn);
    return 0;
}

static int
send_cmd (GxDev *d, const char *hex, int drain)
{
    uint8_t f[1024];
    size_t fl = hex2bin (hex, f, sizeof (f));
    uint8_t acc[8192];
    size_t accn = 0;

    if (fl < 6)
        return -1;
    gx_ec_write_milan (&d->ec, f, fl);
    g_usleep (4000);
    for (int r = 0; r < drain; r++) {
        if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
            return -1;
        g_usleep (1000);
    }
    return 0;
}

static void
set_exit (GxDev *d, const char *hex)
{
    d->exit_prefix_len = hex2bin (hex, d->exit_prefix, sizeof (d->exit_prefix));
    d->exit_hit = FALSE;
}

/* full-rate read window, discard/parse everything, until timeout or the
 * exit frame prefix arrives (same cadence as the validated flow) */
static void
read_phase (GxDev *d, double seconds)
{
    uint8_t acc[65536];
    size_t accn = 0;
    double t0 = gx_now_s ();

    while (gx_now_s () - t0 < seconds && !d->exit_hit) {
        if (g_atomic_int_get (&d->cancelled))
            return;
        if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
            return;
        if (accn > 48000) {
            memmove (acc, acc + 4096, accn - 4096);
            accn -= 4096;
        }
        g_usleep (1000);
    }
}

/* ---- config ---- */

static gboolean
load_hex_file (const char *path, uint8_t *out, size_t max, size_t *out_len)
{
    char line[4096];
    FILE *fp = fopen (path, "r");
    if (!fp)
        return FALSE;
    if (!fgets (line, sizeof (line), fp)) {
        fclose (fp);
        return FALSE;
    }
    fclose (fp);
    line[strcspn (line, "\r\n")] = 0;
    *out_len = hex2bin (line, out, max);
    return *out_len > 0;
}

static const char *cfg_paths[] = {
    "/etc/gxfp5120/cc90.hex",
    "cc90.hex",
};

static gboolean
load_cfg90 (GxDev *d, GError **error)
{
    const char *env = g_getenv ("GXFP5120_CONFIG");

    if (env && *env && load_hex_file (env, d->cfg90, sizeof (d->cfg90), &d->cfg90_len))
        return TRUE;
    for (size_t i = 0; i < G_N_ELEMENTS (cfg_paths); i++)
        if (load_hex_file (cfg_paths[i], d->cfg90, sizeof (d->cfg90), &d->cfg90_len))
            return TRUE;
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                 "90-config frame not found (tried $GXFP5120_CONFIG, %s)",
                 cfg_paths[0]);
    return FALSE;
}

/* ---- PSK provisioning (production write 0xe0, read hash 0xe4) ----
 *
 * The vendor driver generates 32 random bytes, wraps them in a 102-byte
 * whitebox container (gxfp5120-wb.c) and writes the TLV
 *   [0xbb010003 LE32][102 LE32][WB 102][00 00 pad]
 * as the payload of a production write (cmd 0xe0). The MCU stores the key
 * and reports SHA256(WB) through a production read of 0xbb020003 (cmd 0xe4).
 * Only the 0xbb010003 record is needed by the MCU; the vendor's extra
 * 0xbb010002 record is a Windows DPAPI cache (Goodix_Cache.bin).
 */
static int
prod_write_wb (GxDev *d, const uint8_t wb[GX_WB_LEN])
{
    uint8_t f[8 + 112];
    uint8_t payload[112];
    uint8_t acc[2048];
    size_t accn = 0, n = 0;
    uint16_t ilen = 112 + 1;
    uint16_t olen = ilen + 3;
    uint8_t sum = 0;

    memset (payload, 0, sizeof (payload));
    payload[0] = 0x03;          /* 0xbb010003 little-endian */
    payload[1] = 0x00;
    payload[2] = 0x01;
    payload[3] = 0xbb;
    payload[4] = GX_WB_LEN;     /* 102 */
    memcpy (payload + 8, wb, GX_WB_LEN);
    /* bytes 110..111 stay zero: pad the payload to a 4-byte boundary */

    f[n++] = 0xa0;
    f[n++] = (uint8_t) olen;
    f[n++] = (uint8_t) (olen >> 8);
    f[n++] = (uint8_t) (0xa0 + f[1] + f[2]);
    f[n++] = 0xe0;
    f[n++] = (uint8_t) ilen;
    f[n++] = (uint8_t) (ilen >> 8);
    memcpy (f + n, payload, sizeof (payload));
    n += sizeof (payload);
    for (size_t i = 5; i < n; i++)
        sum += f[i];
    f[n++] = (uint8_t) (0xaa - 0xe0 - sum);

    g_debug ("psk: sending whitebox via 0xe0 (frame %zu B)", n);
    if (gx_ec_write_milan (&d->ec, f, n) < 0)
        return -1;

    /* Drain the ACK/result parcels; the vendor waits ~500 ms here and
     * retries once, and the MCU ignores the next command while it is still
     * committing the key, so give it the same window before the hash read. */
    g_usleep (4000);
    {
        double t0 = gx_now_s ();

        while (gx_now_s () - t0 < 0.55) {
            if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
                return -1;
            g_usleep (1000);
        }
    }
    return 0;
}

static int
prod_read_psk_hash (GxDev *d, uint8_t out[32])
{
    static const char req[] = "a00c00ace40900030002bb00000000fd";
    uint8_t f[32], acc[2048];
    size_t fl = hex2bin (req, f, sizeof (f));
    size_t accn = 0;

    d->prod_ok = FALSE;
    d->prod_reply_len = 0;
    if (fl < 6 || gx_ec_write_milan (&d->ec, f, fl) < 0)
        return -1;
    g_usleep (4000);
    {
        double t0 = gx_now_s ();

        while (!d->prod_ok && gx_now_s () - t0 < 0.70) {
            if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
                return -1;
            g_usleep (1000);
        }
    }
    if (!d->prod_ok)
        return -1;

    /* The reply payload is [status=00][tag LE32][len LE32][data...].
     * This sensor answers a read of 0xbb020003 with tag 0xbb010003 (the
     * stored key record); accept both tags and require the 32-byte length. */
    for (size_t i = 0; i + 8 + 32 <= d->prod_reply_len; i++) {
        gboolean tag = (d->prod_reply[i] == 0x03 && d->prod_reply[i + 1] == 0x00 &&
                        d->prod_reply[i + 2] == 0x02 && d->prod_reply[i + 3] == 0xbb) ||
                       (d->prod_reply[i] == 0x03 && d->prod_reply[i + 1] == 0x00 &&
                        d->prod_reply[i + 2] == 0x01 && d->prod_reply[i + 3] == 0xbb);

        if (tag && d->prod_reply[i + 4] == 0x20 && d->prod_reply[i + 5] == 0x00 &&
            d->prod_reply[i + 6] == 0x00 && d->prod_reply[i + 7] == 0x00) {
            memcpy (out, d->prod_reply + i + 8, 32);
            return 0;
        }
    }
    return -1;
}

static gboolean
provision_key (GxDev *d, GError **error)
{
    uint8_t wb[GX_WB_LEN], want[32], got[32];

    if (gx_wb_wrap (d->tls.psk, wb) < 0) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                     "PSK whitebox wrap failed");
        return FALSE;
    }
    gx_wb_hash (wb, want);
    if (prod_write_wb (d, wb) < 0) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                     "PSK production write failed");
        return FALSE;
    }
    if (prod_read_psk_hash (d, got) == 0) {
        if (memcmp (got, want, 32) == 0)
            g_debug ("psk: sensor read-back matches SHA256(WB)");
        else
            g_warning ("psk: read-back hash differs from SHA256(WB)");
    } else {
        g_debug ("psk: hash readback not parsed (reply %zu B)",
                 d->prod_reply_len);
    }
    if (g_getenv ("GXFP5120_TRACE")) {
        GString *s = g_string_new (NULL);

        for (size_t k = 0; k < d->prod_reply_len && k < 64; k++)
            g_string_append_printf (s, "%02x", d->prod_reply[k]);
        g_debug ("psk: reply raw %s", s->str);
        g_string_free (s, TRUE);
    }
    return TRUE;
}

/* ---- mount ---- */

static gboolean
mount_cold (GxDev *d, GError **error)
{
    char cfg_hex[2048];
    uint8_t fr[256];
    size_t fl;

    gx_tls_clear (&d->tls);
    d->alert_seen = FALSE;
    d->alert_desc = 0;
    d->rx_mid = 0;      /* a half-read multi-parcel frame must not leak in */

    /* D5 is the EC's session-cleanup command. A sensor left waiting for our
     * Finished from an aborted handshake ignores a fresh ClientHello until it
     * loses power, so hammer the cleanup a few times (with generous drains)
     * before starting a new session. Idempotent when already clean. */
    for (int i = 0; i < 3; i++) {
        send_cmd (d, "a00600a6d503000000d2", 12);
        g_usleep (150000);
    }
    send_cmd (d, "a00600a6a803000000ff", 12);  /* A8 version */
    send_cmd (d, "a00600a697030001010e", 12);  /* 97 install */
    fl = build_ae_frame (fr);
    {
        char hx[40];
        for (size_t k = 0; k < fl; k++)
            sprintf (hx + 2 * k, "%02x", fr[k]);
        hx[2 * fl] = 0;
        send_cmd (d, hx, 12);
    }
    send_cmd (d, "a00600a6a803000000ff", 12);  /* A8 again */
    send_cmd (d, "a00c00ace40900030002bb00000000fd", 16);  /* E4 challenge */
    send_cmd (d, "a00600a6a203000114f0", 12);  /* A2-1 */
    send_cmd (d, "a00900a982060000000004001e", 12);  /* 82 */
    send_cmd (d, "a00600a6a60300000001", 16);  /* A6 s2h */
    send_cmd (d, "a00600a6a203000114f0", 12);  /* A2-2 */
    send_cmd (d, "a00600a6700300140023", 12);  /* 70 */
    send_cmd (d, "a00c00ac980900780bb900b800b7005e", 12);  /* 98 */
    for (size_t k = 0; k < d->cfg90_len; k++)
        sprintf (cfg_hex + 2 * k, "%02x", d->cfg90[k]);
    cfg_hex[2 * d->cfg90_len] = 0;
    send_cmd (d, cfg_hex, 20);                 /* 90 config */
    if (d->provision_psk && !provision_key (d, error))
        return FALSE;
    send_cmd (d, "a00600a6d103000000d6", 12);  /* D1 */

    /* ClientHello arrives during/after the D1 drain */
    if (d->tls.ch_len != 47) {
        set_exit (d, "b03400e4");
        read_phase (d, 2.0);
    }
    if (d->tls.ch_len != 47) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                     "ClientHello not captured");
        return FALSE;
    }
    g_debug ("mount: ClientHello captured (%zu)", d->tls.ch_len);
    if (g_getenv ("GXFP5120_TRACE"))
        g_debug ("mount: CH random %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                 d->tls.cr[0], d->tls.cr[1], d->tls.cr[2], d->tls.cr[3],
                 d->tls.cr[4], d->tls.cr[5], d->tls.cr[6], d->tls.cr[7],
                 d->tls.cr[8], d->tls.cr[9], d->tls.cr[10], d->tls.cr[11],
                 d->tls.cr[12], d->tls.cr[13], d->tls.cr[14], d->tls.cr[15]);

    /* A sensor left mid-handshake by an earlier attempt can still have an
     * old ClientHello queued (the EC keeps it across a normal poweroff).
     * Keep draining for a moment so the newest client random wins; building
     * the ServerHello from a stale one makes the sensor drop our SH and
     * never emit its CKE. */
    {
        uint8_t acc2[8192];
        size_t n2 = 0;
        double t0 = gx_now_s ();
        while (gx_now_s () - t0 < 0.50)
            drain_read (d, acc2, &n2, sizeof (acc2));
    }
    d->tls.ch_locked = TRUE;
    g_debug ("mount: ServerHello for CH random %02x%02x%02x%02x",
             d->tls.cr[0], d->tls.cr[1], d->tls.cr[2], d->tls.cr[3]);

    fl = gx_tls_build_sh (&d->tls, fr);
    if (g_getenv ("GXFP5120_TRACE")) {
        GString *s = g_string_new (NULL);
        for (size_t k = 0; k < fl; k++)
            g_string_append_printf (s, "%02x", fr[k]);
        g_debug ("tx SH %zu B: %s", fl, s->str);
        g_string_free (s, TRUE);
    }
    /* The EC mailbox is ONE sliding window: whatever we wrote last is what
     * the sensor sees. The reference sequence uses 16-32 ms gaps between
     * records so the peer can consume each one. With 4 ms the
     * ServerHelloDone could overwrite the ServerHello before the sensor read
     * it, and the sensor then answered alert 50 decode_error - which looked
     * like a malformed ServerHello and was intermittent (it depended on when
     * the sensor polled). */
    gx_ec_write_milan (&d->ec, fr, fl);
    g_usleep (20000);
    fl = gx_tls_build_shd (fr);
    gx_ec_write_milan (&d->ec, fr, fl);
    g_usleep (4000);

    /* Whatever alert sits in the EC window now predates our ServerHello (the
     * window keeps stale data across attempts), so it cannot be an answer to
     * our flight. Start counting alerts from here. */
    d->alert_seen = FALSE;
    d->alert_desc = 0;

    /* sensor CKE / CCS / Finished flight: read until the sensor's own
     * Finished record (b0550005) is seen, exactly like cc-cap. A cold
     * sensor after power-on can take several seconds for this. */
    set_exit (d, "b0550005");
    for (int i = 0; i < 6 && d->tls.cke_len != 21 && !d->exit_hit; i++) {
        read_phase (d, 1.0);
        /* A fatal alert means the sensor already aborted the handshake;
         * the remaining seconds of waiting only delay the D5 cleanup and
         * hide the real reason behind "CKE not captured". */
        if (d->alert_seen && d->tls.cke_len != 21)
            break;
    }
    if (d->tls.cke_len != 21) {
        gboolean alert = d->alert_seen;
        unsigned desc = d->alert_desc;

        /* Leave the sensor in a defined state so the next attempt does not
         * need a power cycle. */
        send_cmd (d, "a00600a6d503000000d2", 12);
        if (alert)
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                         "sensor rejected the server flight (TLS alert %u)",
                         desc);
        else
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                         "client key exchange not captured");
        return FALSE;
    }
    g_debug ("mount: CKE captured, sensor finished seen=%d", d->exit_hit);

    gx_tls_derive (&d->tls);
    g_usleep (100000);
    fl = gx_tls_build_ccs (fr);
    gx_ec_write_milan (&d->ec, fr, fl);
    g_usleep (400000);
    fl = gx_tls_build_finished (&d->tls, fr);
    if (fl == 0) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "finished build failed");
        return FALSE;
    }
    gx_ec_write_milan (&d->ec, fr, fl);

    /* D4-2 is sent at +48 ms after the Finished in the reference sequence,
     * and the sensor's session state is only kept if the post-TLS setup follows
     * promptly: with a 300 ms pause every mount came back tls=0, while the
     * fast path reached tls=1. Keep exit_hit cleared so this actually reads
     * instead of returning at once, but stay close to the 48 ms reference. */
    d->exit_hit = FALSE;
    read_phase (d, 0.048);

    /* post-TLS session setup */
    send_cmd (d, "a00600a6d403000000d3", 6);   /* D4-2 */
    d->ae_tls = -1;

    /* Poll the state instead of querying once: the flag can lag the Finished
     * by tens of milliseconds, and the old code answered a slow sensor with a
     * D5 session-cleanup - aborting a session that had just come up (seen as
     * "post-finished AE tls=-1/0" right after a successful handshake). */
    for (int i = 0; i < 10 && d->ae_tls != 1; i++) {
        char hx[40];
        fl = build_ae_frame (fr);
        for (size_t k = 0; k < fl; k++)
            sprintf (hx + 2 * k, "%02x", fr[k]);
        hx[2 * fl] = 0;
        send_cmd (d, hx, 6);
        if (d->ae_tls != 1)
            g_usleep (30000);
    }
    if (d->ae_tls != 1) {
        /* genuinely unmounted: leave the sensor in a defined state */
        g_usleep (20000);
        send_cmd (d, "a00600a6d503000000d2", 6);
        g_usleep (20000);
    }
    g_debug ("mount: post-finished AE tls=%d", d->ae_tls);
    if (d->ae_tls != 1) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                     "sensor did not mount (tls=0)");
        return FALSE;
    }
    gx_tls_save_session (&d->tls, GX_SESSION_FILE);
    d->mounted = TRUE;
    return TRUE;
}

gboolean
gx_dev_ensure_mounted (GxDev *d, GError **error)
{
    uint8_t fr[16];
    char hx[40];
    size_t fl;

    /* While provisioning, skip the AE fast path: the sensor may still hold
     * an old session and a cached session key is useless for the new PSK.
     * mount_cold starts with D5 cleanup and a fresh handshake. */
    if (!d->provision_psk) {
        fl = build_ae_frame (fr);
        for (size_t k = 0; k < fl; k++)
            sprintf (hx + 2 * k, "%02x", fr[k]);
        hx[2 * fl] = 0;
        d->ae_tls = -1;
        send_cmd (d, hx, 8);

        if (d->ae_tls == 1) {
            if (d->tls.have_keys) {
                d->mounted = TRUE;
                return TRUE;
            }
            if (d->tls.have_psk &&
                (gx_tls_load_session (&d->tls, GX_SESSION_FILE) ||
                 gx_tls_load_session (&d->tls, GX_SESSION_FILE_ALT))) {
                gx_tls_derive (&d->tls);
                d->mounted = TRUE;
                return TRUE;
            }
            /* mounted sensor but lost keys: re-init */
        }
    }

    d->mounted = FALSE;
    if (mount_cold (d, error))
        return TRUE;

    /* One automatic retry: the failure path sends D5 cleanup, which can
     * rescue a sensor that was stuck in a previous half-handshake. */
    g_debug ("mount: cold mount failed (%s), retrying once",
             (error && *error) ? (*error)->message : "?");
    g_clear_error (error);
    return mount_cold (d, error);
}

/* ---- vendor FDT base arithmetic ----
 *
 * Recovered from gfspi.dll (decompiled in reports/windows/re/isr*.txt):
 *
 *   gfCheckFDTBase 0x180028e90  reject the report when any (raw>>1) & 0xff
 *                               is 0x00 or 0xff
 *   gfFDTDownbase  0x180028fac  down[i] = ((raw>>1) << 8) | 0x80
 *   gfFDTUPbase    0x1800290b0  up[i]   = (((raw>>1) + k) << 8) | 0x80,
 *                               and for a zone whose bit in the touch word
 *                               is clear: ((k-2) << 8) | 0x80, or 0x1380
 *                               when k == 0
 *
 * The base length is DAT_180314ca8 = 12 bytes, i.e. SIX raw LE16 values --
 * not the twenty bytes the earlier notes assumed. k is ctx+0x5182, written
 * by ChicagoHU_check_and_parse_otp, i.e. the OTP FDT delta.
 *
 * Both results reach the mode frames as `80 <high byte>` pairs, so what the
 * frame builder needs is the high byte: raw>>1 for the down base, and
 * (raw>>1)+k for the up base. The down base is therefore byte-identical to
 * what this driver already sent; the up base is not -- it was being built
 * with the down formula, which leaves it short by the delta (the frozen
 * Windows snapshot differs from its down frame by 0x1a..0x2e per entry).
 */
#define GX_FDT_BASE_N 6

static unsigned
fdt_raw (const uint8_t *base, int k)
{
    return base[2 * k] | ((unsigned) base[2 * k + 1] << 8);
}

static gboolean
fdt_base_valid (const uint8_t *base)
{
    for (int k = 0; k < GX_FDT_BASE_N; k++) {
        unsigned v = (fdt_raw (base, k) >> 1) & 0xff;

        if (v == 0x00 || v == 0xff)
            return FALSE;
    }
    return TRUE;
}

static void
fdt_down_base (const uint8_t *base, uint8_t out[GX_FDT_BASE_N])
{
    for (int k = 0; k < GX_FDT_BASE_N; k++)
        out[k] = (uint8_t) ((fdt_raw (base, k) >> 1) & 0xff);
}

static void
fdt_up_base (const uint8_t *base, unsigned touchflag, unsigned delta,
             uint8_t out[GX_FDT_BASE_N])
{
    for (int k = 0; k < GX_FDT_BASE_N; k++) {
        if (!((touchflag >> k) & 1))
            out[k] = delta ? (uint8_t) ((delta - 2) & 0xff) : 0x13;
        else
            out[k] = (uint8_t) (((fdt_raw (base, k) >> 1) + delta) & 0xff);
    }
}

/* ---- finger detection ----
 *
 * The sensor's FDT reply carries six raw LE16 values; a finger LOWERS them
 * (port notes: clear ~0x160s -> press ~0x090s), i.e. "finger present" means
 * mean < threshold. This unit's clear baseline sits near 0x0f0, so the
 * absolute 0x120 from the notes reads as "finger" with nothing touching the
 * sensor — enroll then captured nothing and remounted. Track the clear
 * baseline and require a real drop instead. */
static int
fdt_threshold (GxDev *d)
{
    if (d->fdt_clear <= GX_FDT_FINGER_DROP)
        return GX_FDT_FINGER_MEAN;
    return d->fdt_clear - GX_FDT_FINGER_DROP;
}

static gboolean
fdt_probe (GxDev *d, int *mean)
{
    uint8_t fdtf[64];
    size_t flf = hex2bin (GX_FDT_FRAME_HEX, fdtf, sizeof (fdtf));
    uint8_t acc[4096];
    size_t accn = 0;

    gx_ec_write_milan (&d->ec, fdtf, flf);
    g_usleep (4000);
    d->fdt_ok = FALSE;
    for (int r = 0; r < 12 && !d->fdt_ok; r++) {
        if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
            return FALSE;
        g_usleep (1000);
    }
    if (!d->fdt_ok)
        return FALSE;
    int m = 0;
    for (int k = 0; k < 6; k++)
        m += d->fdt_frame[11 + 2 * k] | (d->fdt_frame[12 + 2 * k] << 8);
    *mean = m / 6;
    if (*mean > d->fdt_clear)          /* the maximum is the clear baseline */
        d->fdt_clear = *mean;
    g_debug ("fdt: mean 0x%03x clear 0x%03x thresh 0x%03x%s", *mean,
             d->fdt_clear, fdt_threshold (d),
             *mean < fdt_threshold (d) ? "  FINGER" : "");

    /* Where the six-value base sits inside the reply. The vendor reads it at
     * payload+4; this driver has always read it at payload+7. Rather than
     * guess, run the vendor's own gfCheckFDTBase on both candidates once per
     * device: it rejects a base whose (raw>>1) low byte is 0x00 or 0xff, so
     * the offset that passes is the one the sensor is actually using. */
    if (!d->fdt_vendor_logged) {
        static const int offs[2] = { 4, 7 };

        d->fdt_vendor_logged = TRUE;
        /* Byte 5 of the payload reads 0x3f on every reply seen, clear or
         * pressed (2026-12-10) -- six bits for six zones, all set. That is
         * why finger_sched_live treats every zone as touched: the mask is
         * constant, so masking would change nothing. */
        d->fdt_touchflag = d->fdt_frame[9] | ((unsigned) d->fdt_frame[8] << 8);
        for (int i = 0; i < 2; i++) {
            const uint8_t *b = d->fdt_frame + 4 + offs[i];

            g_debug ("fdt: base@payload+%d %04x %04x %04x %04x %04x %04x "
                     "valid %d", offs[i], fdt_raw (b, 0), fdt_raw (b, 1),
                     fdt_raw (b, 2), fdt_raw (b, 3), fdt_raw (b, 4),
                     fdt_raw (b, 5), fdt_base_valid (b));
        }
        g_debug ("fdt: touch word 0x%04x (bytes 8,9 = %02x %02x)",
                 d->fdt_touchflag, d->fdt_frame[8], d->fdt_frame[9]);
    }
    if (d->fdt_base_off < 0) {
        if (fdt_base_valid (d->fdt_frame + 4 + 4))
            d->fdt_base_off = 4;        /* the vendor's offset */
        else if (fdt_base_valid (d->fdt_frame + 4 + 7))
            d->fdt_base_off = 7;        /* the offset this driver used */
    }
    d->fdt_vendor_ok = d->fdt_base_off >= 0 &&
                       fdt_base_valid (d->fdt_frame + 4 + d->fdt_base_off);

    /* keep a no-contact reply: with a finger down the six baselines read
     * ~40% lower (0x068 vs 0x0f7 mean on this sensor), and the operating
     * point derived from them images the whole session under-exposed. The
     * Windows loop calibrates in the background, i.e. never through a
     * finger; this is the closest equivalent we get from the press path. */
    if (*mean >= fdt_threshold (d)) {
        memcpy (d->fdt_base, d->fdt_frame, 24);
        d->fdt_base_ok = TRUE;
    }
    return TRUE;
}

/* Confirmed no-finger FDT state, using the same clear-baseline rule as the
 * press path (finger present means the mean dropped by GX_FDT_FINGER_DROP). */
static gboolean
fdt_finger_off (GxDev *d, int *mean_out)
{
    int mean;

    if (!fdt_probe (d, &mean))
        return FALSE;
    if (mean_out)
        *mean_out = mean;
    return mean >= fdt_threshold (d);
}

/* Windows refreshes ImageBase only after the finger is lifted. Reuse the
 * bounded lift wait from the press path and require a confirmed finger-off
 * FDT reply before the capture. */
static gboolean
wait_finger_off (GxDev *d, GError **error)
{
    int mean = 0;

    if (fdt_finger_off (d, &mean))
        return TRUE;
    for (int waited = 0; waited < 5000; waited += 120) {
        if (check_cancel (d, error))
            return FALSE;
        g_usleep (120000);
        if (fdt_finger_off (d, &mean))
            return TRUE;
    }
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                         "finger-off state not confirmed; lift finger to refresh ImageBase");
    return FALSE;
}

gboolean
gx_dev_wait_finger (GxDev *d, GError **error)
{
    int mean;

    /* flush stale stream from a previous operation so old FDT replies
     * cannot trigger a capture on the spot */
    {
        uint8_t acc[4096];
        size_t accn = 0;
        double t0 = gx_now_s ();
        while (gx_now_s () - t0 < 0.12)
            drain_read (d, acc, &accn, sizeof (acc));
    }

    /* If a finger is already resting on the sensor, wait (bounded) for a
     * lift so the operation starts from a fresh press. */
    if (fdt_probe (d, &mean) && mean < fdt_threshold (d)) {
        for (int waited = 0; waited < 5000; waited += 120) {
            if (check_cancel (d, error))
                return FALSE;
            g_usleep (120000);
            if (!fdt_probe (d, &mean) || mean >= fdt_threshold (d))
                break;
        }
    }

    /* Wait for a press. */
    for (;;) {
        if (check_cancel (d, error))
            return FALSE;
        if (!fdt_probe (d, &mean)) {
            g_usleep (120000);
            continue;
        }
        if (mean < fdt_threshold (d))
            break;
        g_usleep (120000);
    }

    /* Let the contact settle, then confirm it is still down. If it lifted,
     * wait for a fresh press and settle again. */
    for (;;) {
        g_usleep (500000);
        if (check_cancel (d, error))
            return FALSE;
        if (!fdt_probe (d, &mean))
            break;                      /* read trouble: assume still down */
        if (mean < fdt_threshold (d))
            break;                      /* still down */
        for (;;) {
            if (check_cancel (d, error))
                return FALSE;
            if (!fdt_probe (d, &mean)) {
                g_usleep (120000);
                continue;
            }
            if (mean < fdt_threshold (d))
                break;
            g_usleep (120000);
        }
    }
    return TRUE;
}

/* ---- chip registers (Windows: ChipRegRead, MilanGGetDac) ---- */

#define GX_REG_TYPE 0x82     /* REG class: (cmd0 8) | (cmd1 1) */

/* The bit pattern is not guessed: the boot sequence we already replay issues
 * exactly this frame for register 0x0082 with length 2, and the header/length/
 * checksum rules reproduce it byte for byte:
 *   a0 09 00 a9 | 82 | 06 00 | 00 82 00 02 00 | 9e
 * Payload = 00 <reg_lo> <reg_hi> <len_lo> <len_hi> (gfspi.dll ChipRegRead). */
static size_t
build_reg_read (char *hex, size_t hexcap, uint16_t reg, uint16_t len)
{
    uint8_t f[16];
    uint8_t payload[5];
    uint8_t sum = 0, ilen = 6;   /* five payload bytes plus their checksum */
    size_t n = 0;

    payload[0] = 0x00;
    payload[1] = (uint8_t) reg;
    payload[2] = (uint8_t) (reg >> 8);
    payload[3] = (uint8_t) len;
    payload[4] = (uint8_t) (len >> 8);

    f[n++] = 0xa0;
    f[n++] = (uint8_t) (ilen + 3);
    f[n++] = 0x00;
    f[n++] = (uint8_t) (0xa0 + f[1] + f[2]);

    f[n++] = GX_REG_TYPE;
    f[n++] = ilen;
    f[n++] = 0x00;
    for (int i = 0; i < 5; i++)
        f[n++] = payload[i];
    for (size_t i = 5; i < n; i++)
        sum += f[i];
    f[n++] = (uint8_t) (0xaa - GX_REG_TYPE - sum);

    for (size_t i = 0; i < n; i++)
        g_snprintf (hex + i * 2, hexcap - i * 2, "%02x", f[i]);
    return n;
}

/* One register read with the vendor's 200 ms budget (ChipRegRead). Returns
 * FALSE on timeout or a short reply; both are logged with the frame so a
 * hardware run shows what actually came back. */
static gboolean
dev_read_reg (GxDev *d, uint16_t reg, uint8_t *out, size_t len,
              uint32_t budget_ms)
{
    char hex[32];
    uint8_t f[16];
    uint8_t acc[4096];
    size_t accn = 0, fl;
    gint64 deadline;

    build_reg_read (hex, sizeof hex, reg, (uint16_t) len);
    fl = hex2bin (hex, f, sizeof f);
    d->reg_ok = FALSE;
    d->reg_reply_len = 0;
    g_debug ("reg: read 0x%04x x%zu -> %s", reg, len, hex);
    gx_ec_write_milan (&d->ec, f, fl);

    deadline = g_get_monotonic_time () + (gint64) budget_ms * 1000;
    while (g_get_monotonic_time () < deadline) {
        if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
            break;
        if (d->reg_ok) {
            if (d->reg_reply_len < len) {
                g_debug ("reg: short reply 0x%04x: %zu of %zu bytes", reg,
                         d->reg_reply_len, len);
                return FALSE;
            }
            memcpy (out, d->reg_reply, len);
            return TRUE;
        }
        g_usleep (1000);
    }
    g_debug ("reg: no reply for 0x%04x", reg);
    return FALSE;
}

/* ChicagoHUGetDac (gf_chicagoH.c:0x128): four DAC registers and the Tcode,
 * two bytes each, three attempts, each attempt cross-checked against the
 * values OTP stored (CheckDacTcode just compares the five against ctx). On
 * failure the vendor falls back to the stored Tcode and still derives the
 * quotient Windows keeps at ctx+0x13cf8: 0x200/tcode in mode 0, 0xf00/tcode
 * in mode 1. Milan's two-register version (0x220 + 0x5c) is the wrong shape
 * for this sensor. */
static gboolean
dac_matches_otp (GxDev *d, const uint16_t v[5])
{
    if (!d->otp_ok)
        return TRUE;        /* nothing to check against yet */
    return v[0] == d->otp_dac[0] && v[1] == d->otp_dac[1] &&
           v[2] == d->otp_dac[2] && v[3] == d->otp_dac[3] &&
           v[4] == d->otp_tcode;
}

static void
gx_dev_read_dac (GxDev *d)
{
    static const uint16_t regs[5] = { 0x220, 0x236, 0x238, 0x23a, 0x5c };
    uint16_t v[5] = { 0 };
    gboolean ok = FALSE;

    for (int attempt = 0; !ok && attempt < 3; attempt++) {
        gboolean read_ok = TRUE;

        for (int i = 0; i < 5; i++) {
            uint8_t b[2] = { 0 };

            if (!dev_read_reg (d, regs[i], b, 2, 200)) {
                g_debug ("dac: read 0x%03x failed (attempt %d)", regs[i],
                         attempt + 1);
                read_ok = FALSE;
            }
            v[i] = (uint16_t) (b[0] | (b[1] << 8));
        }
        if (!read_ok) {
            g_usleep (20000);
            continue;
        }
        g_debug ("dac: DAC %04x %04x %04x %04x Tcode %04x (attempt %d)",
                 v[0], v[1], v[2], v[3], v[4], attempt + 1);
        if (dac_matches_otp (d, v)) {
            g_debug ("dac: verify tcode and dac success");
            ok = TRUE;
        }
        else {
            g_debug ("dac: verify tcode and dac fail");
            g_usleep (20000);
        }
    }
    if (!ok) {
        if (d->otp_ok) {
            v[4] = d->otp_tcode;
            g_debug ("dac: use stored tcode 0x%04x", v[4]);
        }
        else {
            g_debug ("dac: no usable DAC/Tcode read");
            return;
        }
    }
    /* the OTP copy stays the reference CheckDacTcode compares against; the
     * read values are only reported */
    d->dac = v[0];
    d->tcode = v[4];
    if (d->tcode)
        g_debug ("dac: 0x200/tcode = %u, 0xf00/tcode = %u",
                 0x200 / d->tcode, 0xf00 / d->tcode);
}

/* ---- OTP and the config image (gf_chicagoH.c: ChicagoHU_check_and_parse_otp)
 *
 * The sensor carries a 64-byte one-time-programmed calibration block in three
 * separately checksummed parts: CP, FT and MT. The vendor parses it after the
 * transport is up and patches two values into the config image it downloads
 * (config.c: modify_image_tcode / modify_fdt_delta / modify_fdt_offset):
 *
 *   key 0x5c  Tcode      = ((tcode_diff >> 4) + 1) * 0x10 + 0x40
 *   key 0x82  FDT delta  = (((tcode_diff & 0xf) + 2) * 100 * 0x100 / Tcode
 *                           / 3) >> 4 & 0xff        (low byte kept)
 *   key 0x56  FDT offset = fdtOffset + 4            (low byte, chip 0x2504)
 *
 * That image is the one we already ship as cc90.hex, so the patch applies to
 * it and the frame is resealed afterwards. */

/* CRC-8, x^8 + x^2 + x + 1, initial 0, complemented result: the vendor's
 * 256-byte table at file offset 0x110400 of gfspi.dll is exactly this. */
static uint8_t
otp_crc8 (const uint8_t *p, size_t n)
{
    uint8_t c = 0;

    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c & 0x80) ? (uint8_t) ((c << 1) ^ 0x07) : (uint8_t) (c << 1);
    }
    return (uint8_t) ~c;
}

/* ChicagoHU_OTP_CRC_Check: each block is a scattered slice of the block, its
 * CRC-8 sitting at the end of the block's byte range. */
static void
otp_crc_check (const uint8_t *o, gboolean *cp, gboolean *ft, gboolean *mt)
{
    uint8_t b[32];
    size_t n;

    n = 0;
    memcpy (b + n, o + 0x00, 11); n += 11;
    memcpy (b + n, o + 0x24, 4);  n += 4;
    *cp = otp_crc8 (b, n) == o[0x3c];

    n = 0;
    memcpy (b + n, o + 0x0b, 9);  n += 9;
    b[n++] = o[0x1c];
    memcpy (b + n, o + 0x32, 4);  n += 4;
    memcpy (b + n, o + 0x38, 4);  n += 4;
    b[n++] = o[0x3e];
    *ft = otp_crc8 (b, n) == o[0x3d];

    n = 0;
    memcpy (b + n, o + 0x14, 8);  n += 8;
    memcpy (b + n, o + 0x1d, 7);  n += 7;
    memcpy (b + n, o + 0x28, 10); n += 10;
    memcpy (b + n, o + 0x36, 2);  n += 2;
    *mt = otp_crc8 (b, n) == o[0x3f];
}

/* ChicagoHU_OTP_DAC_Check: the FT copy wins when its block checks out, then
 * the MT copy, and with neither the two are compared byte by byte (three of
 * four agree = pass, the odd one is averaged from its MT neighbours). */
static gboolean
otp_dac_check (const uint8_t *o, gboolean ft_ok, gboolean mt_ok, uint16_t dac[4])
{
    gboolean ft_crc = otp_crc8 (o + 0x32, 4) == o[0x3e];
    gboolean mt_crc = otp_crc8 (o + 0x2e, 4) == o[0x16];
    int same = 0;

    if (ft_ok || ft_crc) {
        for (int i = 0; i < 4; i++)
            dac[i] = o[0x32 + i];
        return TRUE;
    }
    if (mt_ok || mt_crc) {
        for (int i = 0; i < 4; i++)
            dac[i] = o[0x2e + i];
        return TRUE;
    }
    for (int i = 0; i < 4; i++)
        if (o[0x2e + i] && o[0x2e + i] == o[0x32 + i])
            same++;
    if (same < 3) {
        g_debug ("otp: ft/mt dac match num check failed (%d of 4)", same);
        return FALSE;
    }
    for (int i = 0; i < 4; i++) {
        if (o[0x2e + i] == o[0x32 + i])
            dac[i] = o[0x32 + i];
        else
            dac[i] = (uint16_t) ((o[0x2e + ((i + 1) & 3)] +
                                  o[0x2e + ((i + 2) & 3)] +
                                  o[0x2e + ((i + 3) & 3)]) / 3);
    }
    return TRUE;
}

/* Config image TLV table: byte 5 is the table offset, byte 6 its length in
 * bytes, entries are a 16-bit key and a 16-bit value. */
static uint8_t *
cfg_entry (uint8_t *img, size_t n, uint16_t key)
{
    size_t off, len;

    if (n < 8)
        return NULL;
    off = img[5];
    len = img[6];
    for (size_t i = 0; i + 4 <= len && off + i + 4 <= n; i += 4)
        if ((uint16_t) (img[off + i] | (img[off + i + 1] << 8)) == key)
            return img + off + i;
    return NULL;
}

/* The image's own checksum is its last two bytes: 16-bit sum of the LE16
 * words before them, seeded with -0x5a5b and negated (config.c:0x6f words);
 * the frame's trailing checksum follows the rule of build_reg_read(). */
static void
cfg_seal (uint8_t *frame, size_t n)
{
    uint8_t *img = frame + 7;
    size_t img_n = n - 8;
    uint16_t s = (uint16_t) -0x5a5b;
    uint8_t sum = 0;

    if (img_n < 4)
        return;
    for (size_t i = 0; i + 2 < img_n; i += 2)
        s = (uint16_t) (s + (img[i] | (img[i + 1] << 8)));
    s = (uint16_t) -s;
    img[img_n - 2] = (uint8_t) s;
    img[img_n - 1] = (uint8_t) (s >> 8);

    for (size_t i = 5; i + 1 < n; i++)
        sum += frame[i];
    frame[n - 1] = (uint8_t) (0xaa - frame[4] - sum);
}

/* Parse a 64-byte OTP block and, when the Tcode is credible, patch the
 * config image we are about to download. Returns TRUE when values were
 * applied (the caller then has to resend the config frame). */
static gboolean
otp_parse (GxDev *d, const uint8_t *o)
{
    gboolean cp, ft, mt;
    uint16_t dac[4];
    uint8_t tc = 0;
    gboolean applied = FALSE;

    if (d->cfg90_len < 16) {
        g_debug ("otp: config image too short (%zu)", d->cfg90_len);
        return FALSE;
    }
    otp_crc_check (o, &cp, &ft, &mt);
    g_debug ("otp: crc cp %s ft %s mt %s", cp ? "ok" : "fail",
             ft ? "ok" : "fail", mt ? "ok" : "fail");
    if (!otp_dac_check (o, ft, mt, dac)) {
        g_debug ("otp: dac check failed, using the shipped config");
        return FALSE;
    }
    d->otp_ok = TRUE;
    memcpy (d->otp_dac, dac, sizeof dac);

    /* Tcode: otp[0x2a] with otp[0x2b] its complement, else the same pair one
     * step over, else the two copies simply agreeing. */
    if (o[0x2a] && o[0x2a] == (uint8_t) ~o[0x2b])
        tc = o[0x2a];
    else if (o[0x2d] && o[0x2d] == (uint8_t) ~o[0x2b])
        tc = o[0x2d];
    else if (o[0x2a] && o[0x2d] == o[0x2a])
        tc = o[0x2a];
    else
        g_debug ("otp: wrong tcode_diff 0x%02x 0x%02x 0x%02x", o[0x2a],
                 o[0x2b], o[0x2d]);

    if (tc) {
        uint16_t tcode = (uint16_t) ((((tc >> 4) + 1) * 0x10) + 0x40);
        uint32_t delta = (uint32_t) (((tc & 0x0f) + 2) * 100);
        uint8_t *e;

        delta = ((delta * 0x100) / tcode / 3) >> 4;
        d->otp_tcode = tcode;
        d->otp_fdt_delta = (uint8_t) (delta & 0xff);
        g_debug ("otp: tcode %u (0x%02x) fdt delta %u", tcode, tc,
                 d->otp_fdt_delta);

        e = cfg_entry (d->cfg90 + 7, d->cfg90_len - 8, 0x5c);
        if (e) {
            g_debug ("otp: config tcode 0x%04x -> 0x%04x",
                     e[2] | (e[3] << 8), tcode);
            e[2] = (uint8_t) tcode;
            e[3] = (uint8_t) (tcode >> 8);
            applied = TRUE;
        }
        else
            g_debug ("otp: config has no 0x5c key");

        e = cfg_entry (d->cfg90 + 7, d->cfg90_len - 8, 0x82);
        if (e) {
            g_debug ("otp: config fdt delta 0x%02x -> 0x%02x (low byte kept)",
                     e[3], d->otp_fdt_delta);
            e[3] = d->otp_fdt_delta;
            applied = TRUE;
        }
        else
            g_debug ("otp: config has no 0x82 key");
    }

    /* fdtOffset: one nibble of otp[0x1b] that agrees with its complement,
     * Chicago (0x2504) only. */
    if (o[0x1b]) {
        uint8_t b = o[0x1b], off = 0;

        if ((b & 3) == ((b >> 4) & 3))
            off = b & 3;
        else if ((b & 3) == ((~b >> 2) & 3))
            off = b & 3;
        else if (((b >> 4) & 3) == ((~b >> 2) & 3))
            off = (b >> 4) & 3;
        d->otp_fdt_offset = off;
        if (off) {
            uint8_t *e = cfg_entry (d->cfg90 + 7, d->cfg90_len - 8, 0x56);

            g_debug ("otp: fdtOffset 0x%x", off);
            if (e) {
                e[2] = (uint8_t) (off + 4);
                applied = TRUE;
            }
        }
    }
    return applied;
}

/* ProductionReadOtp: device_action(6) -> SpiSendDataToDevice with cmd0 0x0a,
 * cmd1 3 and two zero bytes, i.e. the frame below, 500 ms budget, three
 * attempts 500 ms apart. Bit-identical to the "A6" control frame the boot
 * sequence sends, which is what makes it worth trying at all. */
static gboolean
otp_read (GxDev *d)
{
    uint8_t f[16];
    size_t fl = hex2bin ("a00600a6a60300000001", f, sizeof f);
    uint8_t acc[4096];
    size_t accn = 0;

    for (int attempt = 0; attempt < 3; attempt++) {
        gint64 deadline = g_get_monotonic_time () + 500000;

        d->otp_reply_ok = FALSE;
        d->otp_reply_len = 0;
        gx_ec_write_milan (&d->ec, f, fl);
        while (g_get_monotonic_time () < deadline && !d->otp_reply_ok) {
            if (drain_read (d, acc, &accn, sizeof (acc)) < 0)
                return FALSE;
            g_usleep (1000);
        }
        if (d->otp_reply_ok) {
            g_debug ("otp: %zu byte reply (attempt %d)", d->otp_reply_len,
                     attempt + 1);
            return otp_parse (d, d->otp_reply);
        }
        g_debug ("otp: no reply (attempt %d)", attempt + 1);
        g_usleep (500000);
    }
    g_debug ("otp: read failed, using the shipped config");
    return FALSE;
}

/* The config frame is already built, so after a patch it has to go out again.
 * Windows patches before download; we only get the OTP after the session is
 * up, so the class-2 image request that follows uses the patched image. */
static void
send_cfg90 (GxDev *d)
{
    char hex[2048];

    cfg_seal (d->cfg90, d->cfg90_len);
    for (size_t k = 0; k < d->cfg90_len; k++)
        sprintf (hex + 2 * k, "%02x", d->cfg90[k]);
    hex[2 * d->cfg90_len] = 0;
    send_cmd (d, hex, 20);
}

/* ---- capture ---- */

struct sched {
    double at;
    const char *hex;
};

/* session-start capture (no finger): the full boot/nav/finger-mode sequence
 * seen as the first capture in the Windows log ("ImageBase") */
static const struct sched SCHED_IMAGEBASE[] = {
    { 0.014, "a01200b2360f000901b0b0c0c0a7a7b9b9aeaebebee3" },
    { 0.045, "a00600a6500300010056" },
    { 0.077, "a01200b2360f00090180b080c180a780b880ad80be20" },
    { 0.109, "a00900a982060000820002009e" },
    { 0.141, "a00600a6200300010086" },
};

/* every finger press after the session-start capture uses this short arm
 * (Windows log: 34-frame -> 36-finger-mode -> 20-image) */
static const struct sched SCHED_FINGER[] = {
    { 0.014, "a01200b2340f000a01808980a7808a809280818090ff" },
    { 0.045, "a01200b2360f00090180b080c180a780b880ad80be20" },
    { 0.077, "a00600a6200300010086" },
};

/* ---- live-FDT mode frames ----
 * The Windows driver derives the FDT operating parameters from the raw
 * baselines the device reports in its fdt replies (6x raw16 LE at offset 11
 * of the `a01400b4 36 11` frame) and re-sets the mode frames with them.
 * The 0x34 frame takes gfFDTDownbase (raw>>1) and the 0x36 frame takes
 * gfFDTUPbase (raw>>1 + the OTP FDT delta), both carried as "80 xx" pairs.
 * Enabled by default; set GXFP5120_LIVEFDT=0 to fall back to the frozen
 * replay values.
 * Frame + checksums verified against the Windows driver debug log:
 *   header csum = (0xa0 + len_lo + len_hi) & 0xff
 *   inner  csum = (0xaa - cmd - sum(payload after cmd)) & 0xff      (2026-10-14)
 */
/* Frame layout recovered from the vendor's own builder (usbhal.c
 * SpiSendDataToDevice, gfspi.dll 0x1800815d0):
 *   [a0][len_lo][len_hi][hdr csum][type][len_lo][len_hi][payload][csum]
 * with type = (cmd0 << 4) | (cmd1 << 1), the inner length = payload + 1, and
 * the header length three bytes further. The mode payload is the two sub bytes
 * followed by six 0x80-prefixed parameters. Both lengths are derived, never
 * replayed: the earlier version carried them inside @sub, which stays correct
 * only while the payload size never changes. */
static size_t
build_mode_frame (char *hex, size_t hexcap, uint8_t cmd, const uint8_t sub[2],
                  const uint8_t params[6])
{
    uint8_t f[32];
    uint8_t payload[2 + 12];
    size_t plen = 0, n = 0;
    uint8_t sum = 0;
    uint8_t ilen;               /* inner length: payload + its checksum */

    payload[plen++] = sub[0];
    payload[plen++] = sub[1];
    for (int k = 0; k < 6; k++) {
        payload[plen++] = 0x80;
        payload[plen++] = params[k];
    }
    ilen = (uint8_t) (plen + 1);

    f[n++] = 0xa0;
    f[n++] = (uint8_t) (ilen + 3);
    f[n++] = 0x00;
    f[n++] = (uint8_t) (0xa0 + f[1] + f[2]);

    f[n++] = cmd;
    f[n++] = ilen;
    f[n++] = 0x00;
    for (size_t i = 0; i < plen; i++)
        f[n++] = payload[i];
    for (size_t i = 5; i < n; i++) /* everything after cmd */
        sum += f[i];
    f[n++] = (uint8_t) (0xaa - cmd - sum);

    for (size_t i = 0; i < n; i++)
        g_snprintf (hex + i * 2, hexcap - i * 2, "%02x", f[i]);
    return n;
}

/* returns SCHED_FINGER or a filled @buf with live-derived 34/36 frames.
 * The derived parameters are LOCKED at the first press of the fprintd
 * session: the raw baselines drift slightly between presses, and re-setting
 * per press made consecutive captures image under different setpoints
 * (same-hold frames matched at ~106 but separate presses only 2-10 --
 * 2026-10-14). One lock per session keeps the imaging regime stable.
 *
 * The baselines come from the last NO-CONTACT reply (fdt_base), never from
 * the reply that triggered the press: deriving the operating point through
 * a finger read 0x033 mean instead of 0x07b and left every capture of the
 * session under-exposed (observed 2026-12-03: params 34 4c 2e 30 24 32,
 * i.e. finger-mean/2, where the frozen Windows snapshot gives 89 a7 ...). */
static const struct sched *
finger_sched_live (GxDev *d, struct sched buf[3], char h34[64], char h36[64])
{
    static const uint8_t sub34[2] = { 0x0a, 0x01 };
    static const uint8_t sub36[2] = { 0x09, 0x01 };
    static int live = -1;
    static gboolean locked = FALSE;
    static uint8_t params[6];      /* 0x34: gfFDTDownbase */
    static uint8_t up[6];          /* 0x36: gfFDTUPbase   */

    if (live < 0) {
        const char *env = g_getenv ("GXFP5120_LIVEFDT");

        live = !(env && env[0] == '0'); /* on by default; =0 disables */
    }
    if (!live || !d->fdt_ok)
        return SCHED_FINGER;

    if (!locked) {
        const uint8_t *src = d->fdt_base_ok ? d->fdt_base : d->fdt_frame;
        int off = d->fdt_base_off >= 0 ? d->fdt_base_off : 7;
        const uint8_t *base = src + 4 + off;
        unsigned delta = d->otp_ok ? d->otp_fdt_delta : 0;

        if (fdt_base_valid (base)) {
            fdt_down_base (base, params);
            /* 0x36 is the fdt-up mode set and the vendor's up base is the
             * down base plus the OTP delta. The touch word that decides which
             * zones fall back to the floor value has never been identified in
             * this sensor's reply, so treat every zone as touched (0x3f)
             * rather than invent one. With the delta unknown (OTP off) the two
             * sets are identical, i.e. exactly what this driver sent before. */
            fdt_up_base (base, 0x3f, delta, up);
        } else {
            for (int k = 0; k < 6; k++)
                params[k] = up[k] = (uint8_t) ((fdt_raw (base, k) >> 1) & 0xff);
        }
        locked = TRUE;
        g_debug ("live-fdt: down %02x %02x %02x %02x %02x %02x  up %02x %02x "
                 "%02x %02x %02x %02x  delta 0x%02x base@%d (%s)",
                 params[0], params[1], params[2], params[3], params[4],
                 params[5], up[0], up[1], up[2], up[3], up[4], up[5],
                 delta, off,
                 d->fdt_base_ok ? "no-contact baseline"
                                : "FINGER frame: no clear probe seen");
    }

    build_mode_frame (h34, 64, 0x34, sub34, params);
    build_mode_frame (h36, 64, 0x36, sub36, up);

    memcpy (buf, SCHED_FINGER, sizeof (SCHED_FINGER));
    buf[0].hex = h34;
    buf[1].hex = h36;
    return buf;
}

#define GX_MAX_PARCELS 400
#define GX_IMG_HEAD_LEN 4

/* Diagnosis for a capture window that saw no data-ready pulse at all.
 * Reads the mailbox with the plain [bb f1 + 256] op and logs the distinct
 * windows: data here means the stream is alive and only the IRQ line/pulse is
 * wrong; no data means the sensor ignored the capture commands. Does not
 * change the capture result. */
static void
probe_mailbox (GxDev *d)
{
    uint8_t prev[256];
    gboolean have_prev = FALSE;
    int distinct = 0;

    for (int i = 0; i < 48; i++) {
        uint8_t st[4], win[256];

        if (gx_ec_parcel_read (&d->ec, st, win) < 0)
            break;
        if (have_prev && memcmp (prev, win, sizeof (win)) == 0) {
            g_usleep (1000);
            continue;
        }
        memcpy (prev, win, sizeof (win));
        have_prev = TRUE;
        if (distinct < 8) {
            GString *s = g_string_new (NULL);

            for (int k = 0; k < 16; k++)
                g_string_append_printf (s, "%02x", win[k]);
            g_debug ("capture: no pulse; mailbox window %d st=%02x%02x%02x%02x %s",
                     distinct, st[0], st[1], st[2], st[3], s->str);
            g_string_free (s, TRUE);
        }
        distinct++;
        g_usleep (1000);
    }
    g_debug ("capture: no pulse; %d distinct mailbox windows", distinct);
}

static gboolean
capture_run (GxDev *d, const struct sched *sch, int nsch, double dur,
             uint8_t content[GX_IMG_CONTENT_LEN], GError **error)
{
    size_t cap = GX_MAX_PARCELS * 256;
    uint8_t *stream = g_malloc (cap);
    size_t slen = 0, search_from = 0;
    long img_pos = -1;
    size_t img_expect = 0;
    double t0 = gx_now_s ();
    double t_img = 0;
    size_t si = 0;
    long got = 0;
    gboolean ok = FALSE;

    while (gx_now_s () - t0 < dur && got < GX_MAX_PARCELS) {
        if (check_cancel (d, error))
            goto out;

        double el = gx_now_s () - t0;
        while (si < (size_t) nsch && el >= sch[si].at) {
            uint8_t f[64];
            size_t fl = hex2bin (sch[si].hex, f, sizeof (f));
            gx_ec_write_milan (&d->ec, f, fl);
            si++;
        }

        if (gx_ec_wait_irq (&d->ec, 1) <= 0)
            continue;

        uint8_t st1[4], w1[256];
        if (gx_ec_parcel_read (&d->ec, st1, w1) < 0)
            break;
        got++;

        if (slen + 256 <= cap) {
            memcpy (stream + slen, w1, 256);
            slen += 256;
        }

        /* incremental search for the image record head (b0 45 1e 13) */
        if (img_pos < 0 && slen >= GX_IMG_HEAD_LEN) {
            for (size_t i = search_from; i + GX_IMG_HEAD_LEN <= slen; i++) {
                if (stream[i] == 0xb0 && stream[i + 1] == 0x45 &&
                    stream[i + 2] == 0x1e && stream[i + 3] == 0x13) {
                    img_pos = (long) i;
                    img_expect = 4 + (size_t) stream[i + 1] +
                                 ((size_t) stream[i + 2] << 8);
                    break;
                }
            }
            search_from = slen > 3 ? slen - 3 : 0;
        }
        /* Stop at the record's own length. This used to keep reading to the
         * end of the window, on the theory that the image might be chunked
         * (the vendor reads 14256 B from Milan's 176x54 frame; our record
         * declares 7680 B). The dumped streams say otherwise: 30 of 31 holds
         * contain exactly one image record, and the exception's second
         * "head" sits inside the ciphertext, not after the record. So the
         * rest of the window was spent waiting for data that never arrives:
         * 4.0 s per frame and 1.2 s for the second frame, i.e. 5.2 s of dead
         * time per press and ~50 s of a 10-stage enrolment (journal
         * 2026-12-05: every capture ended exactly dur + 0.35 s later). */
        if (img_pos >= 0 && slen >= (size_t) img_pos + img_expect)
            {
                ok = TRUE;
                t_img = gx_now_s () - t0;
                break;
            }
    }

    {
        int heads = 0;
        g_autoptr(GString) hs = g_string_new (NULL);

        for (size_t i = 0; i + 4 <= slen; i++) {
            if (stream[i] == 0xb0 && stream[i + 1] == 0x45) {
                if (heads < 4)
                    g_string_append_printf (hs, " [%zu:%02x%02x%02x%02x]", i,
                                            stream[i], stream[i + 1],
                                            stream[i + 2], stream[i + 3]);
                heads++;
            }
        }
        g_debug ("capture: stream %zu B in %ld parcels, %d record heads%s",
                 slen, got, heads, heads ? hs->str : "");
        if (ok)
            g_debug ("capture: image record complete after %.0f ms of a "
                     "%.0f ms window", t_img * 1000.0, dur * 1000.0);
        if (d->dump_dir) {
            static int seq;
            g_autofree char *p = g_strdup_printf ("%s/cap%03d.stream.bin",
                                                  d->dump_dir, ++seq);
            g_file_set_contents (p, (const char *) stream, (gssize) slen, NULL);
        }
    }

    if (ok) {
        uint8_t pt[16384];
        int ptlen = gx_tls_decrypt_app (&d->tls, stream + img_pos, img_expect,
                                        pt, sizeof (pt));
        if (ptlen < GX_IMG_CONTENT_LEN) {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                         "image decrypt failed (%d)", ptlen);
            ok = FALSE;
        } else if (memcmp (pt, "\x20\x0a\x1e\x00", 4) != 0) {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                         "image header mismatch");
            ok = FALSE;
        } else {
            memcpy (content, pt, GX_IMG_CONTENT_LEN);
        }
    } else if (!*error) {
        if (got == 0)
            probe_mailbox (d);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                     "no image record in %ld parcels", got);
    }

    if (ok && d->dump_dir) {
        static int seq;
        g_autofree char *p = g_strdup_printf ("%s/cap%03d.content.bin",
                                              d->dump_dir, ++seq);
        g_autoptr(GError) derr = NULL;

        if (g_file_set_contents (p, (const char *) content,
                                 GX_IMG_CONTENT_LEN, &derr))
            g_debug ("dump: wrote %s", p);
        else
            g_debug ("dump: FAILED %s (%s)", p,
                     derr ? derr->message : "unknown");
    }

out:
    g_free (stream);
    return ok;
}

/* Windows gf_update_all_base: measure the FDT base before and after the T0
 * image, and adopt T0 as ImageBase only when both checks confirm no finger
 * (upstream gdix51c0_session_prime_t0 uses fdt2_finger_off && fdt3_finger_off).
 * Otherwise refuse the frame and defer the refresh to the next confirmed
 * finger-off moment. */
static gboolean
image_base_capture_checked (GxDev *d, const char *where, GError **error)
{
    uint8_t content[GX_IMG_CONTENT_LEN];
    g_autoptr(GError) cerr = NULL;
    gboolean fdt_before, fdt_after;
    gboolean captured;
    int mean_before = 0, mean_after = 0;

    fdt_before = fdt_finger_off (d, &mean_before);
    captured = capture_run (d, SCHED_IMAGEBASE, G_N_ELEMENTS (SCHED_IMAGEBASE),
                            4.0, content, &cerr);
    fdt_after = fdt_finger_off (d, &mean_after);
    g_debug ("%s: ImageBase T0 %s; FDT finger-off before=%d after=%d",
             where, captured ? "captured" : "missed", fdt_before, fdt_after);

    if (!captured) {
        if (cerr)
            g_propagate_error (error, g_steal_pointer (&cerr));
        else
            g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                                 "ImageBase T0 capture failed");
        return FALSE;
    }
    if (!fdt_before || !fdt_after) {
        g_debug ("%s: refusing ImageBase without confirmed finger-off "
                 "(fdt1=%u fdt2=%u); deferring to post-lift capture",
                 where, fdt_before, fdt_after);
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                             "ImageBase refused: finger-off not confirmed");
        return FALSE;
    }

    gx_chicago_unpack_raw (content, GX_IMG_CONTENT_LEN, d->image_base);
    d->image_base_ok = TRUE;
    d->image_base_deferred = FALSE;
    return TRUE;
}

static gboolean
chicago_prepare_image_base (GxDev *d, GError **error)
{
    return gx_chicago_prepare (&d->chicago, d->image_base,
                               d->otp_reply_len >= GOODIX_CHICAGO_SENSOR_ID_LEN ?
                               d->otp_reply : NULL,
                               d->otp_reply_len, error);
}

gboolean
gx_dev_capture_image (GxDev *d, uint8_t content[GX_IMG_CONTENT_LEN],
                      double dur, GError **error)
{
    struct sched live[3];
    char h34[64], h36[64];
    const struct sched *sch;

    g_usleep (80000);

    sch = finger_sched_live (d, live, h34, h36);

    /* NOTE: do not remount here. A capture timeout is usually just a press
     * that produced no image (or a finger held from the previous stage), and
     * remounting a live sensor needs a fresh ClientHello, which it cannot
     * emit while it is still streaming - the mount then fails with "ClientHello
     * not captured" and, worse, wedges the sensor. The caller re-arms and
     * retries instead; a genuinely dropped session is recovered at open. */
    return capture_run (d, sch, G_N_ELEMENTS (SCHED_FINGER), dur,
                        content, error);
}

/* ---- features ---- */

/* One capture attempt: capture + decode + quality gates + feature
 * extraction. On failure @error is set and the attempt is retryable. */
static gboolean
capture_features_once (GxDev *d, const char *tag, double dur, void **out,
                       GError **error)
{
    uint8_t content[GX_IMG_CONTENT_LEN];
    double img[GX_IMG_W * GX_IMG_H];
    double std, mn, mean = 0;

    if (!gx_dev_capture_image (d, content, dur, error))
        return FALSE;

    gx_img_decode_content (content, img);

    std = gx_img_std (img, GX_IMG_W * GX_IMG_H);
    mn = gx_img_min (img, GX_IMG_W * GX_IMG_H);
    for (int i = 0; i < GX_IMG_W * GX_IMG_H; i++)
        mean += img[i];
    mean /= GX_IMG_W * GX_IMG_H;

    g_debug ("capture%s: raw std %.1f min %.0f mean %.0f", tag, std, mn, mean);

    if (mn > GX_NOFINGER_MIN || mean > GX_NOFINGER_MEAN) {
        /* sensor returned a no-contact / mid-transition frame instead of
         * the finger; the caller re-captures while the finger is held */
        g_debug ("capture%s rejected: no finger in frame (min %.0f mean %.0f)",
                 tag, mn, mean);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                     "no finger in frame");
        return FALSE;
    }

    if (std < GX_GATE_STD) {
        g_debug ("capture%s rejected: contrast %.1f (no finger?)", tag, std);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "low contrast");
        return FALSE;
    }

    /* keep the raster as captured: the matcher wants the ridge band, which
     * the deband step below partly removes (its row/column medians sit on
     * the ~9.5 px ridge period, so along a ridge it subtracts the ridge). */
    double mimg[GX_IMG_W * GX_IMG_H];
    memcpy (mimg, img, sizeof mimg);

    gx_img_deband (img, GX_IMG_W, GX_IMG_H);

    /* coverage + the side the finger is missing, the input to both the
     * enrolment coverage floor and the guide window */
    d->last_coverage = gx_img_coverage (img, GX_IMG_W, GX_IMG_H,
                                        d->last_hint, sizeof d->last_hint);
    g_debug ("capture%s: coverage %.2f (%s)", tag, d->last_coverage,
             d->last_hint);

    /* Features come from the ridge band, not the raster: the sensor shows
     * six or seven smooth ridges with no minutiae, and at 2x upscale the
     * 15 px BRIEF patch covered less than one ridge period, so descriptors
     * locked onto the 4 px fixed-pattern lattice instead. Feeding the band
     * filter output at the sensor raster raises cross-press inliers from
     * 2-4 to 20-114 for presses over the same region while presses over a
     * different region stay at 2-5. */
    gx_img_ridge_filter (mimg, GX_IMG_W, GX_IMG_H);

    int w, h;
    double *up = gx_img_upscale (mimg, GX_IMG_W, GX_IMG_H, GX_UPSCALE, &w, &h);
    GxSiftFeatures *f = gx_sift_extract (up, w, h);
    g_free (up);

    if (!f || gx_sift_keypoints (f) < GX_MIN_KEYPOINTS) {
        g_debug ("capture%s rejected: %u keypoints", tag,
                 f ? gx_sift_keypoints (f) : 0);
        gx_sift_free (f);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "few keypoints");
        return FALSE;
    }

    *out = f;
    return TRUE;
}

/* Capture one press into up to two feature sets from the same hold. The
 * second frame is a bonus: it stays NULL if it failed any quality gate.
 * Callers take the better match of the two, which removes most of the
 * per-press capture-quality luck (2026-10-14). */
gboolean
gx_dev_capture_features (GxDev *d, void **out_a, void **out_b, GError **error)
{
    for (int attempt = 0; attempt < 3; attempt++) {
        g_autoptr(GError) aerr = NULL;

        if (check_cancel (d, error))
            return FALSE;
        /* Only probe the session when we believe it is down. Probing a live
         * sensor mid-stream can report tls=0 and trigger a destructive cold
         * mount; open() already established the session. */
        if (!d->mounted && !gx_dev_ensure_mounted (d, error))
            return FALSE;
        if (attempt == 0) {
            if (!gx_dev_wait_finger (d, error))
                return FALSE;
            g_usleep (350000); /* let the contact settle after finger detect */
        } else {
            g_usleep (300000);
        }
        if (capture_features_once (d, "", 4.0, out_a, &aerr))
            break;

        if (attempt == 2) {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                         "no usable fingerprint capture (%s)",
                         aerr ? aerr->message : "unknown");
            return FALSE;
        }
    }

    /* bonus second frame from the same hold (short window: the sensor has
     * usually only one image per press, so do not burn 4 s here) */
    *out_b = NULL;
    {
        g_autoptr(GError) berr = NULL;

        g_usleep (150000);
        if (!capture_features_once (d, " (2nd)", 1.2, out_b, &berr))
            g_debug ("second capture unavailable: %s", berr->message);
    }

    return TRUE;
}

void
gx_dev_free_features (void *features)
{
    if (features)
        gx_sift_free (features);
}

int
gx_dev_match_features (void *probe, void *enrolled)
{
    return gx_sift_match (probe, enrolled);
}

unsigned
gx_dev_features_keypoints (void *features)
{
    return features ? gx_sift_keypoints (features) : 0;
}

/* ---- Chicago probes ---- */

/* One capture attempt: capture + no-finger gate + vendor preprocessing.
 * On failure @error is set and the attempt is retryable. */
static gboolean
capture_probe_once (GxDev *d, const char *tag, double dur,
                    GoodixChicagoRuntimeProbe **out, GError **error)
{
    uint8_t content[GX_IMG_CONTENT_LEN];
    double img[GX_IMG_W * GX_IMG_H];
    double std, mn, mean = 0;
    GoodixChicagoRuntimeReject reject = GOODIX_CHICAGO_RUNTIME_REJECT_NONE;
    g_autoptr(GError) perr = NULL;
    GoodixChicagoRuntimeProbe *probe;

    if (!gx_dev_capture_image (d, content, dur, error))
        return FALSE;

    gx_img_decode_content (content, img);

    std = gx_img_std (img, GX_IMG_W * GX_IMG_H);
    mn = gx_img_min (img, GX_IMG_W * GX_IMG_H);
    for (int i = 0; i < GX_IMG_W * GX_IMG_H; i++)
        mean += img[i];
    mean /= GX_IMG_W * GX_IMG_H;

    g_debug ("capture%s: raw std %.1f min %.0f mean %.0f", tag, std, mn, mean);

    if (mn > GX_NOFINGER_MIN || mean > GX_NOFINGER_MEAN) {
        g_debug ("capture%s rejected: no finger in frame (min %.0f mean %.0f)",
                 tag, mn, mean);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                     "no finger in frame");
        return FALSE;
    }

    if (std < GX_GATE_STD) {
        g_debug ("capture%s rejected: contrast %.1f (no finger?)", tag, std);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "low contrast");
        return FALSE;
    }

    d->last_coverage = gx_img_coverage (img, GX_IMG_W, GX_IMG_H,
                                        d->last_hint, sizeof d->last_hint);
    g_debug ("capture%s: coverage %.2f (%s)", tag, d->last_coverage,
             d->last_hint);

    probe = gx_chicago_probe (&d->chicago, content, GX_IMG_CONTENT_LEN,
                              &reject, &perr);
    if (!probe) {
        if (perr) {
            g_propagate_error (error, g_steal_pointer (&perr));
            return FALSE;
        }
        g_debug ("capture%s rejected: chicago preprocess reject=%d",
                 tag, (int) reject);
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                     "capture rejected (%s)",
                     reject == GOODIX_CHICAGO_RUNTIME_REJECT_BAD_INPUT ?
                     "bad input" :
                     reject == GOODIX_CHICAGO_RUNTIME_REJECT_NO_FEATURES ?
                     "no features" : "poor capture");
        return FALSE;
    }

    *out = probe;
    return TRUE;
}

/* Capture one press into up to two Chicago probes from the same hold. */
gboolean
gx_dev_capture_probes (GxDev *d, GoodixChicagoRuntimeProbe **out_a,
                       GoodixChicagoRuntimeProbe **out_b, GError **error)
{
    if (!d->mounted && !gx_dev_ensure_mounted (d, error))
        return FALSE;

    if (!d->chicago.ready) {
        gboolean pending = !d->image_base_ok || d->image_base_deferred;

        if (!d->image_base_ok) {
            g_autoptr(GError) ierr = NULL;

            if (!wait_finger_off (d, error))
                return FALSE;
            if (!image_base_capture_checked (d, "post-lift", &ierr)) {
                g_debug ("post-lift: ImageBase capture skipped (%s)",
                         ierr ? ierr->message : "?");
                g_propagate_error (error, g_steal_pointer (&ierr));
                return FALSE;
            }
        }

        g_autoptr(GError) cerr = NULL;

        if (!chicago_prepare_image_base (d, &cerr)) {
            g_propagate_error (error, g_steal_pointer (&cerr));
            return FALSE;
        }
        g_debug ("chicago: ready after %s (sensor id %02x%02x%02x%02x...)",
                 pending ? "post-lift ImageBase" : "open ImageBase",
                 d->chicago.sensor_id[0], d->chicago.sensor_id[1],
                 d->chicago.sensor_id[2], d->chicago.sensor_id[3]);
    }

    for (int attempt = 0; attempt < 3; attempt++) {
        g_autoptr(GError) aerr = NULL;

        if (check_cancel (d, error))
            return FALSE;
        if (!d->mounted && !gx_dev_ensure_mounted (d, error))
            return FALSE;
        if (attempt == 0) {
            if (!gx_dev_wait_finger (d, error))
                return FALSE;
            g_usleep (350000);
        } else {
            g_usleep (300000);
        }
        if (capture_probe_once (d, "", 4.0, out_a, &aerr))
            break;

        if (attempt == 2) {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                         "no usable fingerprint capture (%s)",
                         aerr ? aerr->message : "unknown");
            return FALSE;
        }
    }

    *out_b = NULL;
    {
        g_autoptr(GError) berr = NULL;

        g_usleep (150000);
        if (!capture_probe_once (d, " (2nd)", 1.2, out_b, &berr))
            g_debug ("second capture unavailable: %s", berr->message);
    }

    return TRUE;
}

/* ---- lifecycle ---- */

gboolean
gx_dev_open (GxDev *d, const char *spidev_override, GError **error)
{
    const char *env;

    env = g_getenv ("GXFP5120_SPIDEV");
    if (env && *env)
        d->spi_path = g_strdup (env);
    else if (spidev_override && *spidev_override)
        d->spi_path = g_strdup (spidev_override);
    else
        d->spi_path = g_strdup ("/dev/spidev0.0");
    env = g_getenv ("GXFP5120_GPIOCHIP");
    d->gpio_path = g_strdup (env && *env ? env : "/dev/gpiochip0");
    env = g_getenv ("GXFP5120_GPIO_LINE");
    d->gpio_line = env && *env ? atoi (env) : 17;
    env = g_getenv ("GXFP5120_SPI_HZ");
    d->spi_hz = env && *env ? (uint32_t) strtoul (env, NULL, 0) : 10000000;
    d->spi_mode = 0;
    d->dump_dir = g_getenv ("GXFP5120_DUMP_DIR");
    /* fprintd runs with PrivateTmp=true, so /var/tmp inside the unit is a
     * private tmpfs: a dump directory created by the user does not exist
     * there and every write fails. Create whatever path we were given. */
    if (d->dump_dir && *d->dump_dir)
        g_mkdir_with_parents (d->dump_dir, 0700);
    g_debug ("open: spidev=%s gpio=%s dump_dir=%s", d->spi_path, d->gpio_path,
             d->dump_dir && *d->dump_dir ? d->dump_dir : "(unset)");
    g_atomic_int_set (&d->cancelled, 0);
    /* decide the FDT base offset afresh each session, and log the verdict
     * once per session (see fdt_probe) */
    d->fdt_base_off = -1;
    d->fdt_vendor_logged = FALSE;
    d->image_base_ok = FALSE;
    d->image_base_deferred = FALSE;

    if (gx_ec_open (&d->ec, d->spi_path, d->gpio_path, d->gpio_line,
                    d->spi_mode, d->spi_hz, error) < 0)
        return FALSE;
    d->ec_open = TRUE;

    {
        const char *prov = g_getenv ("GXFP5120_PROVISION_PSK");

        if (prov && *prov) {
            if (gx_tls_load_psk_file (&d->tls, prov, error) < 0)
                goto fail;
            d->provision_psk = TRUE;
            d->provision_new = FALSE;
            g_debug ("psk: will write key from %s to the sensor", prov);
        } else if (d->provision_new && d->tls.have_psk) {
            /* retry of a generated key whose first mount failed */
            d->provision_psk = TRUE;
            g_debug ("psk: retrying with the unsaved generated key");
        } else if (gx_tls_load_psk (&d->tls, error) < 0) {
            g_clear_error (error);
            if (gx_random_bytes (d->tls.psk, 32) < 0) {
                g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                             "no PSK file and random generation failed");
                goto fail;
            }
            d->tls.psk_len = 32;
            d->tls.have_psk = TRUE;
            d->provision_psk = TRUE;
            d->provision_new = TRUE;
            g_debug ("psk: no PSK file found, generated a new key");
        } else {
            d->provision_psk = FALSE;
            d->provision_new = FALSE;
        }
    }
    if (!d->cfg90_len && !load_cfg90 (d, error))
        goto fail;

    if (!gx_dev_ensure_mounted (d, error))
        goto fail;

    if (d->provision_new && d->tls.have_psk) {
        const char *save = g_getenv ("GXFP5120_PSK_SAVE");

        if (!save || !*save)
            save = GX_PSK_STATE_FILE;
        if (gx_tls_save_psk (save, d->tls.psk) == 0) {
            g_debug ("psk: provisioned key saved to %s", save);
            d->provision_new = FALSE;
        } else {
            g_warning ("psk: provisioned key could not be saved to %s: %s",
                       save, g_strerror (errno));
        }
    }
    d->provision_psk = FALSE;

    /* OTP calibration (ChicagoHU_check_and_parse_otp). Windows parses the
     * block before downloading its config; our transport only carries the
     * production read once the session is up, so the patched image is sent
     * again here and the imaging that follows uses this unit's Tcode and
     * FDT delta instead of the shipped defaults. Opt-in until the reply has
     * been seen on this wire: GXFP5120_OTP=1. */
    env = g_getenv ("GXFP5120_OTP");
    if (env && env[0] == '1') {
        if (otp_read (d)) {
            send_cfg90 (d);
            g_debug ("otp: patched config sent (tcode %u fdt delta %u "
                     "fdtOffset %u)", d->otp_tcode, d->otp_fdt_delta,
                     d->otp_fdt_offset);
        }
    }

    /* Windows takes a session-start (no finger) T0 capture before any press.
     * Like gf_update_all_base, adopt it as ImageBase only when the FDT base
     * checks around T0 confirm no finger. A miss or a finger frame is refused
     * and captured again after a confirmed lift in the first action. A
     * failure here must not block device open. */
    {
        g_autoptr(GError) ig_err = NULL;

        if (image_base_capture_checked (d, "open", &ig_err))
            g_debug ("open: ImageBase adopted");
        else {
            d->image_base_deferred = TRUE;
            g_debug ("open: ImageBase refused/deferred (%s)",
                     ig_err ? ig_err->message : "?");
        }
    }

    if (d->image_base_ok) {
        g_autoptr(GError) cerr = NULL;

        if (chicago_prepare_image_base (d, &cerr))
            g_debug ("chicago: ready (sensor id %02x%02x%02x%02x...)",
                     d->chicago.sensor_id[0], d->chicago.sensor_id[1],
                     d->chicago.sensor_id[2], d->chicago.sensor_id[3]);
        else
            g_debug ("chicago: prepare failed (%s)",
                     cerr ? cerr->message : "?");
    } else {
        g_debug ("chicago: ImageBase pending; matcher waits for post-lift capture");
    }

    /* Windows reads DAC/Tcode during open (MilanGGetDac). Opt-in: the reply
     * layout is inferred from the one REG frame we hold on the wire, so the
     * first run should be watched rather than assumed. */
    env = g_getenv ("GXFP5120_DAC");
    if (env && env[0] == '1')
        gx_dev_read_dac (d);

    return TRUE;

fail:
    /* Leaving the spidev open and the IRQ line requested makes the very
     * next claim fail with "GPIO_V2_GET_LINE(17): Device or resource
     * busy" - observed after a failed mount. */
    gx_dev_close (d);
    return FALSE;
}

void
gx_dev_close (GxDev *d)
{
    if (d->ec_open)
        gx_ec_close (&d->ec);
    d->ec_open = FALSE;
    d->mounted = FALSE;
    d->image_base_ok = FALSE;
    d->image_base_deferred = FALSE;
    gx_chicago_save_calibration (&d->chicago);
    gx_chicago_clear (&d->chicago);
}
