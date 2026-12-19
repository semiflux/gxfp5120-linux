// SPDX-License-Identifier: LGPL-2.1-or-later
/* Glue between the GXFP5120 transport/EC driver and the Chicago backend. */

#include <string.h>

#include <glib/gstdio.h>

#include "gxfp5120-chicago.h"
#include "chicago/goodix-chicago-template.h"

#define GX_CONTENT_HEADER 8u
#define GX_CONTENT_PIXELS 5120u

void
gx_chicago_unpack_raw (const guint8 *content, gsize content_len,
                       guint16 raw[GOODIX_CHICAGO_PIXELS])
{
    const guint8 *c;
    guint16 stream[GOODIX_CHICAGO_PIXELS];

    memset (raw, 0, GOODIX_CHICAGO_PIXELS * sizeof (guint16));
    if (!content || content_len < GX_CONTENT_HEADER + (GX_CONTENT_PIXELS / 4) * 6)
        return;

    c = content + GX_CONTENT_HEADER;
    for (guint i = 0; i < GX_CONTENT_PIXELS / 4; i++) {
        const guint8 *p = c + i * 6;
        guint16 v[4];

        v[0] = (guint16) (((p[0] & 0x0f) << 8) | p[1]);
        v[1] = (guint16) ((p[3] << 4) | (p[0] >> 4));
        v[2] = (guint16) (((p[5] & 0x0f) << 8) | p[2]);
        v[3] = (guint16) ((p[4] << 4) | (p[5] >> 4));
        memcpy (stream + i * 4, v, sizeof v);
    }

    /* The wire stream is x*64+y (80 columns of 64 samples). The vendor
     * preprocessor wants row-major y*80+x, the same regroup as upstream's
     * gdix51c0_decode_12bpp_to_16bpp: dst = (n % 64) * 80 + (n / 64). */
    for (guint n = 0; n < GOODIX_CHICAGO_PIXELS; n++)
        raw[(n % 64) * 80 + (n / 64)] = stream[n];
}

static const char *
gx_chicago_calibration_path (void)
{
    const char *path = g_getenv ("GXFP5120_CALIBRATION_FILE");

    return (path && *path) ? path
                           : "/var/lib/gxfp5120/chicago-calibration.bin";
}

static gboolean
gx_chicago_calibration_save_file (
    const guint8 sensor_id[GOODIX_CHICAGO_SENSOR_ID_LEN], GBytes *payload)
{
    const char *path = gx_chicago_calibration_path ();
    g_autofree gchar *dir = g_path_get_dirname (path);
    g_autoptr(GError) error = NULL;

    g_mkdir_with_parents (dir, 0755);
    if (!goodix_chicago_calibration_save (path, sensor_id, payload, &error)) {
        g_warning ("gxfp5120: could not save calibration to %s: %s",
                   path, error ? error->message : "unknown error");
        return FALSE;
    }
    g_chmod (path, 0600);
    return TRUE;
}

gboolean
gx_chicago_prepare (GxChicago *ch,
                    const guint16 image_base[GOODIX_CHICAGO_PIXELS],
                    const guint8 *otp, gsize otp_len,
                    GError **error)
{
    g_autoptr(GError) lerr = NULL;
    g_autoptr(GBytes) payload = NULL;

    gx_chicago_clear (ch);

    if (otp && otp_len >= GOODIX_CHICAGO_SENSOR_ID_LEN) {
        memcpy (ch->sensor_id, otp, GOODIX_CHICAGO_SENSOR_ID_LEN);
        ch->have_sensor_id = TRUE;
    }

    if (ch->have_sensor_id) {
        const char *path = gx_chicago_calibration_path ();

        payload = goodix_chicago_calibration_load (path, ch->sensor_id, &lerr);
        if (payload) {
            g_autoptr(GError) rerr = NULL;
            GBytes *rebased = goodix_chicago_calibration_rebase (
                payload, image_base, &rerr);
            guint32 count = 0;

            if (rebased) {
                g_clear_pointer (&payload, g_bytes_unref);
                payload = rebased;
            } else {
                g_warning ("gxfp5120: could not rebase calibration: %s",
                           rerr ? rerr->message : "unknown error");
            }
            if (goodix_chicago_calibration_get_temporal_sample_count (
                    payload, &count, NULL))
                g_debug ("gxfp5120: loaded calibration (%u temporal samples) from %s",
                         count, path);
        } else {
            if (!g_error_matches (lerr, G_FILE_ERROR, G_FILE_ERROR_NOENT) &&
                !g_error_matches (lerr, G_IO_ERROR, G_IO_ERROR_NOT_FOUND))
                g_warning ("gxfp5120: ignoring calibration %s: %s",
                           path, lerr ? lerr->message : "unknown error");
            g_clear_error (&lerr);
        }
    }

    if (!payload) {
        payload = goodix_chicago_calibration_generate (image_base);
        if (!payload) {
            g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                                 "chicago: calibration generation failed");
            return FALSE;
        }
        if (ch->have_sensor_id) {
            if (gx_chicago_calibration_save_file (ch->sensor_id, payload))
                g_debug ("gxfp5120: generated and saved calibration (%s)",
                         gx_chicago_calibration_path ());
        } else {
            g_debug ("gxfp5120: no sensor id, calibration not saved");
        }
    }

    ch->calibration = g_steal_pointer (&payload);
    ch->pre = goodix_chicago_preprocessor_new (ch->calibration, image_base,
                                               &lerr);
    if (!ch->pre) {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                     "chicago: preprocessor init failed (%s)",
                     lerr ? lerr->message : "unknown");
        gx_chicago_clear (ch);
        return FALSE;
    }

    ch->ready = TRUE;
    return TRUE;
}

void
gx_chicago_save_calibration (GxChicago *ch)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(GBytes) updated = NULL;

    if (!ch || !ch->pre || !ch->calibration || !ch->have_sensor_id)
        return;

    updated = goodix_chicago_preprocessor_export_calibration (ch->pre, &error);
    if (!updated) {
        g_warning ("gxfp5120: could not export calibration: %s",
                   error ? error->message : "unknown error");
        return;
    }
    if (g_bytes_equal (updated, ch->calibration))
        return;
    gx_chicago_calibration_save_file (ch->sensor_id, updated);
}

void
gx_chicago_clear (GxChicago *ch)
{
    if (!ch)
        return;
    g_clear_pointer (&ch->pre, goodix_chicago_preprocessor_free);
    g_clear_pointer (&ch->calibration, g_bytes_unref);
    ch->have_sensor_id = FALSE;
    ch->ready = FALSE;
}

GoodixChicagoRuntimeProbe *
gx_chicago_probe (GxChicago *ch, const guint8 *content, gsize content_len,
                  GoodixChicagoRuntimeReject *reject, GError **error)
{
    guint16 raw[GOODIX_CHICAGO_PIXELS];

    if (!ch || !ch->ready) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                             "chicago backend is not ready (no ImageBase)");
        return NULL;
    }

    gx_chicago_unpack_raw (content, content_len, raw);
    return goodix_chicago_runtime_prepare_probe (ch->pre, raw, reject, error);
}

gboolean
gx_chicago_match (GxChicago *ch, const GoodixChicagoRuntimeProbe *probe,
                  GVariant *print_data,
                  GoodixChicagoMatchTemplateResult *result, GError **error)
{
    if (!ch || !ch->ready) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                             "chicago backend is not ready (no ImageBase)");
        return FALSE;
    }
    return goodix_chicago_runtime_match_print_data (
        probe, print_data, ch->sensor_id, ch->calibration, result, error);
}

GVariant *
gx_chicago_print_data (GxChicago *ch, const GoodixChicagoEnrollment *enrollment,
                       GError **error)
{
    g_autoptr(GBytes) packed = NULL;

    if (!ch || !ch->ready) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                             "chicago backend is not ready (no ImageBase)");
        return NULL;
    }

    packed = goodix_chicago_enrollment_pack (enrollment, error);
    if (!packed)
        return NULL;

    return goodix_chicago_print_data_build (ch->sensor_id, ch->calibration,
                                            packed);
}

gboolean
gx_chicago_enroll_add (GoodixChicagoEnrollment *enrollment,
                       const GoodixChicagoSubtemplateView *view,
                       GoodixChicagoEnrollmentResult *result,
                       GError **error)
{
    if (goodix_chicago_enrollment_get_count (enrollment) == 0)
        return goodix_chicago_enrollment_insert_first (
            enrollment, view->records, view->record_count, view->active_count,
            view->quality, view->coverage, view->metric_data, result, error);

    return goodix_chicago_enrollment_insert_next (
        enrollment, view->records, view->record_count, view->active_count,
        view->quality, view->coverage, view->metric_data, result, error);
}
