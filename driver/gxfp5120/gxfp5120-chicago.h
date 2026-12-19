/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Glue between the GXFP5120 transport/EC driver and the Chicago backend
 * (driver/gxfp5120/chicago, from libfprint-goodix-spi).
 */
#pragma once

#include <glib.h>

#include "chicago/goodix-chicago-runtime.h"
#include "chicago/goodix-chicago-template.h"

G_BEGIN_DECLS

/* Per-session Chicago state: ImageBase-derived calibration and preprocessor. */
typedef struct {
    GoodixChicagoPreprocessor *pre;
    GBytes    *calibration;
    guint8     sensor_id[GOODIX_CHICAGO_SENSOR_ID_LEN];
    gboolean   have_sensor_id;
    gboolean   ready;
} GxChicago;

/* Widen a 7688-byte content frame to the 80x64 12-bit raw words the vendor
 * preprocessor expects (wire order: index = x * 64 + y). */
void gx_chicago_unpack_raw (const guint8 *content, gsize content_len,
                            guint16 raw[GOODIX_CHICAGO_PIXELS]);

/* Build calibration + preprocessor from the no-finger ImageBase frame.
 * @otp is the OTP reply (first 16 bytes are the sensor id), or NULL. */
gboolean gx_chicago_prepare (GxChicago *ch,
                             const guint16 image_base[GOODIX_CHICAGO_PIXELS],
                             const guint8 *otp, gsize otp_len,
                             GError **error);
void gx_chicago_clear (GxChicago *ch);

/* Save the preprocessor's learned temporal gain state to the calibration file
 * when it changed during the session. */
void gx_chicago_save_calibration (GxChicago *ch);

/* Preprocess one content frame into a runtime probe. Returns NULL with
 * @reject set (and *error NULL) when the frame was rejected. */
GoodixChicagoRuntimeProbe *gx_chicago_probe (GxChicago *ch,
                                             const guint8 *content,
                                             gsize content_len,
                                             GoodixChicagoRuntimeReject *reject,
                                             GError **error);

/* Score a probe against an enrolled print's fpi-data. */
gboolean gx_chicago_match (GxChicago *ch,
                           const GoodixChicagoRuntimeProbe *probe,
                           GVariant *print_data,
                           GoodixChicagoMatchTemplateResult *result,
                           GError **error);

/* Wrap an enrollment into the print's fpi-data variant. */
GVariant *gx_chicago_print_data (GxChicago *ch,
                                 const GoodixChicagoEnrollment *enrollment,
                                 GError **error);

/* Insert one probe view into an enrollment (first sample vs later). */
gboolean gx_chicago_enroll_add (GoodixChicagoEnrollment *enrollment,
                                const GoodixChicagoSubtemplateView *view,
                                GoodixChicagoEnrollmentResult *result,
                                GError **error);

G_END_DECLS
