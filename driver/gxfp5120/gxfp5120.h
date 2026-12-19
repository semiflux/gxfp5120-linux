/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * GXFP5120 (GF3658 "Milan" via ITE EC bridge) — shared driver definitions.
 *
 * Transport : ITE EC SPI bridge intercepted through /dev/spidevX.Y + GPIO IRQ
 *             line (raw uapi ioctls, see gxfp5120-ec.c).
 * TLS       : PSK-AES128-CBC-SHA256 (0x00AE), host = TLS server, sensor =
 *             client. Server flight is generated live per session.
 * Image     : one TLS record; plaintext = 8B header + 5120 px 12-bit.
 * Matcher   : mb13 SigFM (FAST-9 + BRIEF-256 + RANSAC), see goodix_sift.h.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <glib.h>
#include <gio/gio.h>

#include "gxfp5120-chicago.h"

#define GX_WB_LEN 102
#define GX_PSK_STATE_FILE "/var/lib/gxfp5120/psk.bin"
#define GX_IMG_W 80
#define GX_IMG_H 61
#define GX_IMG_PIXELS_RAW 5120
#define GX_IMG_CONTENT_LEN 7688
/* the feature extractor runs on the sensor raster: at 2x the 15 px BRIEF
 * patch covered less than one ridge period and cross-press matching collapsed */
#define GX_UPSCALE 1
/* Verify/identify gate. The SIGFM inlier count alone is too coarse to be
 * the only gate: on a completed 6-view enrollment (2026-12-10) genuine
 * presses scored 7-12 while presses that missed the enrolled patches scored
 * 2-4, so no single floor cuts both ways - at 12 only one press in four
 * passed, at 7 the misses would have passed too. The same presses do
 * separate cleanly on the photometric metrics measured through the winning
 * transform: genuine frames gave zncc 796-941 / agreement 819-923, the
 * misses zncc 48-571 / agreement 521-718. So the inlier count keeps its
 * role as a sanity floor and the pixel agreement decides. */
#define GX_MATCH_MIN_SCORE 6   /* SIGFM inliers through the best view */
#define GX_MATCH_MIN_ZNCC 700  /* milli-NCC of the overlapping pixels */
#define GX_MATCH_MIN_AGREE 780 /* permille of agreeing descriptors */
#define GX_ENROLL_MIN_PAIR 12 /* refuse enrollments whose views never even
                               * cross-match this much (featureless captures).
                               * 2026-12-04 ridge-band features: presses over
                               * the same region score 19-79, presses over a
                               * different region 0-10, so 12 sits in the
                               * valley; to be re-checked against another
                               * finger. */
#define GX_ENROLL_MAX_VIEWS 6    /* Windows: choose_enroll_img_num. How many
                                  * views the enrolment template keeps; a new
                                  * capture replaces the weakest one. */
#define GX_ENROLL_NEW_REGION_MAX 0.55 /* Windows: max_overlay_ratio /
                                  * del_enroll_img_overlay_threshold. A press
                                  * whose overlap with a stored view covers
                                  * more than this fraction of the 80x61
                                  * raster adds no new finger area, so the
                                  * stage is retried with a direction hint
                                  * instead of counting. Half a strip (2 mm)
                                  * displaced leaves ~50% overlap. */
#define GX_ENROLL_DUP_OVERLAP 45 /* two captures scoring this high cover the
                                  * same region, so only the better one is
                                  * kept (Windows:
                                  * del_enroll_img_overlay_threshold /
                                  * _AdapterChooseLessOverlayEnrollImg). */
#define GX_ENROLL_MIN_COVERAGE 0.35 /* Windows: min_image_coverage. Fraction of
                                   * the strip that must carry ridge pattern
                                   * before a capture is worth storing;
                                   * GXFP5120_MIN_COVERAGE overrides. */
#define GX_ENROLL_MAX_REJECTS 3 /* per stage: how many times to ask for another
                                 * press before accepting a capture that does
                                 * not cross-match the views already collected.
                                 * Windows gates this with
                                 * choose_enroll_img_quality_threshold and
                                 * min_image_coverage (gfspi.dll CONFIG DATA). */
/* display-domain pixel minimum separating no-contact/mid-transition frames
 * (min >= ~1830) from real finger frames (min <= ~880) — measured across
 * 200+ captures 2026-10-14; frames above this get re-captured */
#define GX_NOFINGER_MIN 1200.0
/* the minimum is not enough: no-contact frames measured 2026-12-04 had
 * min 628-975 (i.e. below GX_NOFINGER_MIN) while their mean stayed at
 * 1930-1950; finger frames had mean 590-820. Gate on the mean, whose gap is
 * wide and does not depend on a single dark pixel. */
#define GX_NOFINGER_MEAN 1200.0
#define GX_ENROLL_MIN_MATCH 10 /* logging bar for stage-vs-prior-view scores (not enforced) */
#define GX_ENROLL_STAGES GOODIX_CHICAGO_ENGINE_REQUIRED_SAMPLES

/* ---- transport ---- */

typedef struct {
    int fd;        /* spidev */
    int chip_fd;   /* gpiochip */
    int line_fd;   /* requested GPIO line event fd */
    uint32_t hz;
    uint8_t mode;
} GxEc;

int  gx_ec_open (GxEc *ec, const char *spidev, const char *gpiochip,
                 int line, uint8_t mode, uint32_t hz, GError **error);
void gx_ec_close (GxEc *ec);
int  gx_ec_xfer (GxEc *ec, const uint8_t *tx, uint8_t *rx, size_t len);
int  gx_ec_parcel_read (GxEc *ec, uint8_t st[4], uint8_t win[256]);
int  gx_ec_write_milan (GxEc *ec, const uint8_t *frame, size_t flen);
int  gx_ec_wait_irq (GxEc *ec, int timeout_ms);

double   gx_now_s (void);
uint64_t gx_now_us (void);

/* ---- TLS ---- */

typedef struct {
    gboolean  have_psk;
    uint8_t   psk[64];
    size_t    psk_len;
    uint8_t   sr[32];          /* our ServerHello random */
    uint8_t   cr[32];          /* sensor ClientHello random */
    uint8_t   master[48];
    uint8_t   cmac[32], smac[32], cwk[16], swk[16];
    uint8_t   ch_msg[64];  size_t ch_len;
    gboolean  ch_locked;       /* stop tracking new ClientHellos once the
                                * ServerHello has been built from one */
    uint8_t   cke_msg[64]; size_t cke_len;
    uint8_t   sh_msg[96];  size_t sh_len;
    gboolean  have_keys;
} GxTls;

int      gx_tls_load_psk (GxTls *t, GError **error);
int      gx_tls_load_psk_file (GxTls *t, const char *path, GError **error);
int      gx_tls_save_psk (const char *path, const uint8_t psk[32]);
void     gx_tls_clear (GxTls *t);
size_t   gx_tls_build_sh (GxTls *t, uint8_t *frame);   /* generates sr */
size_t   gx_tls_build_shd (uint8_t *frame);
size_t   gx_tls_build_ccs (uint8_t *frame);
void     gx_tls_derive (GxTls *t);
size_t   gx_tls_build_finished (GxTls *t, uint8_t *frame);
int      gx_tls_decrypt_app (const GxTls *t, const uint8_t *frame,
                             size_t flen, uint8_t *pt, size_t pt_cap);
/* session cache: two hex lines (client random, server random) */
void     gx_tls_save_session (const GxTls *t, const char *path);
gboolean gx_tls_load_session (GxTls *t, const char *path);

/* ---- PSK whitebox / provisioning ---- */

int      gx_wb_wrap (const uint8_t psk[32], uint8_t out[GX_WB_LEN]);
void     gx_wb_hash (const uint8_t wb[GX_WB_LEN], uint8_t out[32]);
int      gx_random_bytes (uint8_t *out, size_t n);

/* ---- image pipeline ---- */

void         gx_img_decode_content (const uint8_t content[GX_IMG_CONTENT_LEN],
                                    double *out /* GX_IMG_W*GX_IMG_H */);
double       gx_img_std (const double *img, int n);
double       gx_img_coverage (const double *img, int w, int h,
                              char *hint, size_t hint_len);
double       gx_img_min (const double *img, int n);
void         gx_img_deband (double *img, int w, int h);
double      *gx_img_upscale (const double *img, int w, int h, int scale,
                             int *out_w, int *out_h);
void         gx_img_ridge_filter (double *img, int w, int h);

/* ---- protocol / capture flow ---- */

typedef struct {
    GxEc     ec;
    GxTls    tls;
    gboolean ec_open;
    /* last EC read window, for overlap-based delta reconstruction */
    uint8_t  rx_prev[256];
    size_t   rx_prev_len;
    size_t   rx_mid;            /* bytes still expected of a multi-parcel frame */
    gboolean mounted;             /* last AE probe said tls=1 and keys ready */
    volatile gint cancelled;

    /* PSK provisioning (production write to 0xbb010003). provision_psk is
     * set when this open must write d->tls.psk's whitebox to the sensor;
     * provision_new means the key was generated here and should be saved
     * after the TLS handshake proves the sensor accepted it. */
    gboolean provision_psk;
    gboolean provision_new;
    uint8_t  prod_reply[64];
    size_t   prod_reply_len;
    gboolean prod_ok;

    uint8_t  fdt_frame[32];
    gboolean fdt_ok;
    int      fdt_clear;           /* highest (clear) FDT mean seen so far */
    /* last FDT reply taken with no finger on the sensor: the only one whose
     * baselines describe the sensor rather than the finger's load */
    uint8_t  fdt_base[32];
    gboolean fdt_base_ok;

    /* Vendor FDT base arithmetic (gfCheckFDTBase / gfFDTDownbase /
     * gfFDTUPbase). The base is DAT_180314ca8 = 12 bytes, i.e. SIX raw LE16
     * values, and the up base adds the OTP FDT delta (ctx+0x5182). */
    unsigned fdt_touchflag;       /* candidate touch word from the reply */
    gboolean fdt_vendor_ok;       /* gfCheckFDTBase accepted the base */
    int      fdt_base_off;        /* payload offset of the base, -1 unknown */
    gboolean fdt_vendor_logged;

    /* last chip-register reply (type 0x82), filled by the RX parser; the
     * caller checks the length before trusting it */
    uint8_t  reg_reply[32];
    size_t   reg_reply_len;
    gboolean reg_ok;
    uint16_t dac, tcode;          /* ChicagoHUGetDac results, if read */

    /* OTP: the per-unit calibration block ChicagoHU_check_and_parse_otp
     * parses (four DACs, Tcode, FDT delta, FDT offset). The Tcode and the
     * delta are patched into the config image before download, so they set
     * this unit's imaging operating point. */
    uint8_t  otp_reply[64];
    size_t   otp_reply_len;
    gboolean otp_reply_ok;
    gboolean otp_ok;
    uint16_t otp_dac[4];
    uint16_t otp_tcode;
    uint8_t  otp_fdt_delta;
    uint8_t  otp_fdt_offset;
    int      ae_tls;              /* last mcu-state query: isTlsConnected bit */

    uint8_t  exit_prefix[8];
    size_t   exit_prefix_len;
    gboolean exit_hit;

    /* sensor->host TLS alert (11-byte frame); a fatal one aborts the
     * handshake, so the mount must not keep waiting for a CKE */
    gboolean alert_seen;
    unsigned alert_desc;

    uint8_t  cfg90[1024];
    size_t   cfg90_len;
    const char *dump_dir;         /* optional debug dumps */

    /* guidance for the last capture: how much of the strip the finger
     * covers and which way it has to move (see gx_img_coverage) */
    double   last_coverage;
    char     last_hint[16];

    /* Chicago backend: ImageBase raw frame (no finger) captured at open,
     * plus the calibration and preprocessor derived from it */
    guint16   image_base[GOODIX_CHICAGO_PIXELS];
    gboolean  image_base_ok;
    gboolean  image_base_deferred; /* T0 refused/missed; retry after lift */
    GxChicago chicago;

    char    *spi_path;
    char    *gpio_path;
    int      gpio_line;
    uint32_t spi_hz;
    uint8_t  spi_mode;
} GxDev;

gboolean gx_dev_open (GxDev *d, const char *spidev_override, GError **error);
void     gx_dev_close (GxDev *d);
gboolean gx_dev_ensure_mounted (GxDev *d, GError **error);
gboolean gx_dev_wait_finger (GxDev *d, GError **error);
gboolean gx_dev_capture_image (GxDev *d, uint8_t content[GX_IMG_CONTENT_LEN],
                               double dur, GError **error);

/* shared helpers (proto) */
/* captures one press into up to two feature sets (the second comes from the
 * same hold and may be NULL); callers pick the better of the two */
gboolean gx_dev_capture_features (GxDev *d, void **out_a, void **out_b,
                                  GError **error);
/* one press into up to two Chicago runtime probes (the second may be NULL) */
gboolean gx_dev_capture_probes (GxDev *d, GoodixChicagoRuntimeProbe **out_a,
                                GoodixChicagoRuntimeProbe **out_b,
                                GError **error);
void     gx_dev_free_features (void *features);
int      gx_dev_match_features (void *probe, void *enrolled);
unsigned gx_dev_features_keypoints (void *features);
