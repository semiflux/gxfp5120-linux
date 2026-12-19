/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * GXFP5120 libfprint driver — Goodix GF3658 "Milan" behind the ITE EC SPI
 * bridge, ACPI GXFP5120-family. Developed on a MateBook D 14 (MACHD-WXX9);
 * validated on a MateBook D 15 (BOD-WXX9, EC firmware GF_ITE_EC_20066) where
 * the EC data-ready line is gpio 279, not 17 — set GXFP5120_GPIO_LINE.
 *
 * Matching uses the Chicago backend (driver/gxfp5120/chicago, from
 * libfprint-goodix-spi): raw captures go through the vendor preprocessor and
 * templates are vendor print data (GVariant "(uayayay)") in the print's
 * "fpi-data" variant.
 */
#define FP_COMPONENT "gxfp5120"

#include "fpi-device.h"
#include "fpi-log.h"
#include "fpi-print.h"

#include "gxfp5120.h"

#include <glib/gstdio.h>

struct _FpiDeviceGxfp5120
{
  FpDevice parent;

  GxDev dev;
  gchar *spidev_path; /* set in probe from the udev match */
  gint enroll_stage;  /* stages completed in the current enroll action */
  gint enroll_rejects; /* unused, kept for the guide file format */
  gint enroll_last_dir; /* last move-* hint given, or -1 for none */
  gint last_pair;     /* last verify/identify score */
  GoodixChicagoEnrollment *enroll; /* live state during an enroll action */
  GoodixChicagoEngineEnrollmentPolicy policy; /* vendor enrollment policy */
  GoodixChicagoRuntimeProbe *deferred_probe;   /* saved first tipped sample */
};

G_DECLARE_FINAL_TYPE (FpiDeviceGxfp5120, fpi_device_gxfp5120,
                      FPI, DEVICE_GXFP5120, FpDevice);
G_DEFINE_TYPE (FpiDeviceGxfp5120, fpi_device_gxfp5120, FP_TYPE_DEVICE);

/* ---- template (print "fpi-data") ---- */

/* Returns a new ref, or NULL when the print is not a Chicago print. */
static GVariant *
print_data_get (FpPrint *print)
{
  GVariant *data = NULL;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data)
    {
      fp_warn ("print has no template data; re-enroll");
      return NULL;
    }
  if (!g_variant_is_of_type (data,
                             G_VARIANT_TYPE (GOODIX_CHICAGO_PRINT_DATA_TYPE)))
    {
      fp_warn ("print template is not Chicago data (%s); re-enroll",
               g_variant_get_type_string (data));
      g_variant_unref (data);
      return NULL;
    }
  return data;
}

/* error mapping: gate/"no image" failures are retryable (user presses again) */
static GError *
maybe_retry_error (GError *error)
{
  if (error && (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA) ||
                g_error_matches (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT)))
    {
      g_clear_error (&error);
      return fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL);
    }
  return error;
}

/* The Windows driver can tell the UI "move the finger up" because it ships
 * both halves (enroll_overlay_tip_start/step/end in its config). libfprint
 * has no channel for that: fprintd's EnrollStatus is one of a fixed set of
 * strings, none of which carries a direction. So we publish the same
 * information to a file instead, and tools/gxfp-guide.py watches it. Nothing
 * in the biometric path depends on this file existing or succeeding. */
static void
guide_write (FpiDeviceGxfp5120 *self, const char *state, const char *hint)
{
  const char *path = g_getenv ("GXFP5120_GUIDE_FILE");
  g_autofree gchar *dir = NULL, *tmp = NULL, *body = NULL;

  if (path == NULL || *path == '\0')
    path = "/run/gxfp5120/guide";

  dir = g_path_get_dirname (path);
  g_mkdir_with_parents (dir, 0755);

  body = g_strdup_printf ("state=%s\nstage=%d\nstages=%d\nhint=%s\n"
                          "coverage=%.2f\npair=%d\n",
                          state, self->enroll_stage, GX_ENROLL_STAGES,
                          (hint && *hint) ? hint : "hold",
                          self->dev.last_coverage, self->last_pair);
  tmp = g_strdup_printf ("%s.tmp", path);
  if (g_file_set_contents (tmp, body, -1, NULL))
    g_rename (tmp, path);
  /* a failed write just means no guide window is running; not worth a log */
}

/* ---- open / close ---- */

static void
open_thread_func (GTask *task, gpointer source, gpointer task_data,
                  GCancellable *cancellable)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (source);
  g_autoptr(GError) error = NULL;

  if (!gx_dev_open (&self->dev, self->spidev_path, &error))
    g_task_return_error (task, g_steal_pointer (&error));
  else
    g_task_return_boolean (task, TRUE);
}

static void
open_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;

  g_task_propagate_boolean (G_TASK (res), &error);
  fpi_device_open_complete (FP_DEVICE (source), g_steal_pointer (&error));
}

static void
dev_open (FpDevice *dev)
{
  GTask *task = g_task_new (dev, NULL, open_done, NULL);

  g_task_run_in_thread (task, open_thread_func);
  g_object_unref (task);
}

static void
dev_close (FpDevice *dev)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);

  guide_write (self, "idle", "hold");
  gx_dev_close (&self->dev);
  fpi_device_close_complete (dev, NULL);
}

static void
dev_cancel (FpDevice *dev)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);

  g_atomic_int_set (&self->dev.cancelled, 1);
}

/* ---- enroll ---- *
 *
 * fprintd/libfprint contract (1.94): ONE enroll action runs all
 * nr_enroll_stages captures inside the driver, calling
 * fpi_device_enroll_progress() after each stage and completing with the
 * accumulated FpPrint at the end.
 *
 * Each press takes one probe (or two from the same hold), adds its view to the
 * vendor Chicago enrollment, and then runs the vendor's own enrollment policy
 * (GoodixChicagoEngineEnrollmentPolicy): 12 accepted samples, up to 8 position
 * hints, and the defer/restore rule for the first tipped sample. The envelope
 * in the print's "fpi-data" is rebuilt after every accepted stage.
 */

/* Why a sample was refused: the policy's reject detail is the direction the
 * finger must move to land inside the overlay window. */
static const char *
gx_policy_message (guint detail)
{
  switch (detail)
    {
    case 1: return "Finger is too high; move it lower.";
    case 2: return "Finger is too low; move it higher.";
    case 3: return "Finger is too far left; move it right.";
    default: return "Finger is too far right; move it left.";
    }
}

static const char *
gx_policy_hint (guint detail)
{
  switch (detail)
    {
    case 1: return "move-down";
    case 2: return "move-up";
    case 3: return "move-right";
    default: return "move-left";
    }
}

static void gx_enroll_launch_stage (FpDevice *dev, const char *hint);

static void
enroll_stage_thread_func (GTask *task, gpointer source, gpointer task_data,
                          GCancellable *cancellable)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (source);
  g_autoptr(GError) error = NULL;
  GoodixChicagoRuntimeProbe *pa = NULL, *pb = NULL;
  GPtrArray *pair;

  if (!gx_dev_capture_probes (&self->dev, &pa, &pb, &error))
    {
      g_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  pair = g_ptr_array_new_with_free_func (
    (GDestroyNotify) goodix_chicago_runtime_probe_free);
  g_ptr_array_add (pair, pa);
  if (pb)
    g_ptr_array_add (pair, pb);
  g_task_return_pointer (task, pair, (GDestroyNotify) g_ptr_array_unref);
}

static void
enroll_stage_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (source);
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) pair = g_task_propagate_pointer (G_TASK (res), &error);
  FpPrint *print = NULL;
  GVariant *data = NULL;
  g_autoptr(GError) ierr = NULL;
  GoodixChicagoEnrollmentResult er = { 0 };
  gboolean inserted = FALSE;
  const GoodixChicagoSubtemplateView *view = NULL;
  guint reject_detail = 0;
  gboolean accepted;
  const char *next_hint = "press";

  if (error)
    {
      GError *mapped = maybe_retry_error (g_steal_pointer (&error));

      if (mapped->domain == FP_DEVICE_RETRY)
        {
          /* re-arm; gx_enroll_launch_stage() tells fprintd we are scanning */
          g_clear_error (&mapped);
          gx_enroll_launch_stage (dev, "press");
          return;
        }
      fpi_device_enroll_complete (dev, NULL, mapped);
      return;
    }

  fpi_device_get_enroll_data (dev, &print);
  if (fpi_print_get_type (print) == FPI_PRINT_UNDEFINED)
    fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, FALSE);

  if (!self->enroll)
    self->enroll = goodix_chicago_enrollment_new ();

  for (guint i = 0; i < pair->len && !inserted; i++)
    {
      const GoodixChicagoSubtemplateView *v =
        goodix_chicago_runtime_probe_get_view (
          g_ptr_array_index (pair, i));

      if (gx_chicago_enroll_add (self->enroll, v, &er, &ierr))
        {
          inserted = TRUE;
          view = v;
          fp_info ("enroll: sample %u: records %u quality %u coverage %u "
                   "position %u,%u progress %u (%s frame)",
                   goodix_chicago_enrollment_get_count (self->enroll),
                   v->record_count, v->quality, v->coverage,
                   er.position_x, er.position_y, er.progress,
                   i == 0 ? "first" : "second");
        }
      else
        {
          fp_warn ("enroll: %s frame insert failed (%s)",
                   i == 0 ? "first" : "second",
                   ierr ? ierr->message : "unknown");
          g_clear_error (&ierr);
        }
    }

  if (!inserted)
    {
      fpi_device_enroll_complete (
        dev, NULL,
        fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                  "could not add enrollment sample"));
      return;
    }

  accepted = goodix_chicago_engine_enrollment_policy_accept (
    &self->policy, er.position_x, er.position_y, &reject_detail);

  if (self->policy.defer_current_sample)
    {
      if (self->deferred_probe)
        g_clear_pointer (&self->deferred_probe,
                         goodix_chicago_runtime_probe_free);
      if (!goodix_chicago_enrollment_drop_last (self->enroll, &ierr))
        {
          fpi_device_enroll_complete (
            dev, NULL,
            fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                      "could not defer sample (%s)",
                                      ierr ? ierr->message : "unknown"));
          return;
        }
      /* keep the probe that produced this view (first or second frame) */
      {
        guint idx = 0;

        for (guint i = 0; i < pair->len; i++)
          if (goodix_chicago_runtime_probe_get_view (
                g_ptr_array_index (pair, i)) == view)
            {
              idx = i;
              break;
            }
        self->deferred_probe =
          g_ptr_array_steal_index (pair, idx);
      }
      fp_info ("enroll: sample deferred (first tip); will re-add after "
               "the next sample");
    }

  if (self->policy.restore_deferred_sample)
    {
      const GoodixChicagoSubtemplateView *dv;
      GoodixChicagoEnrollmentResult der = { 0 };

      if (!self->deferred_probe)
        {
          fpi_device_enroll_complete (
            dev, NULL,
            fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                      "missing deferred enrollment sample"));
          return;
        }
      dv = goodix_chicago_runtime_probe_get_view (self->deferred_probe);
      if (!gx_chicago_enroll_add (self->enroll, dv, &der, &ierr))
        {
          fpi_device_enroll_complete (
            dev, NULL,
            fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                      "could not re-add deferred sample (%s)",
                                      ierr ? ierr->message : "unknown"));
          return;
        }
      g_clear_pointer (&self->deferred_probe,
                       goodix_chicago_runtime_probe_free);
      fp_info ("enroll: deferred sample restored (samples now %u)",
               goodix_chicago_enrollment_get_count (self->enroll));
    }

  data = gx_chicago_print_data (&self->dev.chicago, self->enroll, &ierr);
  if (!data)
    {
      fpi_device_enroll_complete (
        dev, NULL,
        fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                  "could not build template (%s)",
                                  ierr ? ierr->message : "unknown"));
      return;
    }
  /* floating variant; g_object_set consumes the ref */
  g_object_set (print, "fpi-data", data, NULL);

  self->enroll_stage = self->policy.used;
  if (!accepted)
    {
      next_hint = gx_policy_hint (reject_detail);
      fp_info ("enroll: sample refused (position %u,%u, reject %u); "
               "move hint: %s, accepted %u/%u, attempt %u",
               er.position_x, er.position_y, reject_detail,
               next_hint, self->policy.used,
               GX_ENROLL_STAGES, self->policy.touched);
      fpi_device_enroll_progress (
        dev, self->enroll_stage, print,
        fpi_device_retry_new_msg (FP_DEVICE_RETRY_CENTER_FINGER,
                                  "%s", gx_policy_message (reject_detail)));
    }
  else
    {
      fp_info ("enroll: accepted %u/%u (samples %u, attempt %u, "
               "position %u,%u)", self->enroll_stage, GX_ENROLL_STAGES,
               goodix_chicago_enrollment_get_count (self->enroll),
               self->policy.touched, er.position_x, er.position_y);
      fpi_device_enroll_progress (dev, self->enroll_stage, print, NULL);
    }

  if (goodix_chicago_engine_enrollment_policy_complete (&self->policy))
    {
      g_clear_pointer (&self->deferred_probe,
                       goodix_chicago_runtime_probe_free);
      g_clear_pointer (&self->enroll, goodix_chicago_enrollment_free);
      guide_write (self, "idle", "hold");
      fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
    }
  else
    {
      gx_enroll_launch_stage (dev, next_hint);
    }
}

static void
gx_enroll_launch_stage (FpDevice *dev, const char *hint)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);
  GTask *task;

  /* The stage thread blocks in gx_dev_wait_finger() until a finger is
   * pressed. fprintd-enroll prints no "place your finger" text of its own,
   * so emit a retry progress event first: the client then prints
   * "Enroll result: enroll-retry-scan", which at least tells the user the
   * sensor is armed and waiting for a press. */
  fpi_device_enroll_progress (dev, self->enroll_stage, NULL,
                              fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));

  guide_write (self, "enroll", hint);

  task = g_task_new (dev, NULL, enroll_stage_done, NULL);
  g_task_run_in_thread (task, enroll_stage_thread_func);
  g_object_unref (task);
}

static void
dev_enroll (FpDevice *dev)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);

  g_clear_pointer (&self->deferred_probe, goodix_chicago_runtime_probe_free);
  g_clear_pointer (&self->enroll, goodix_chicago_enrollment_free);
  self->enroll = goodix_chicago_enrollment_new ();
  goodix_chicago_engine_enrollment_policy_init (&self->policy);
  self->enroll_stage = 0;
  self->enroll_rejects = 0;
  self->enroll_last_dir = -1;
  self->last_pair = 0;
  gx_enroll_launch_stage (dev, "press");
}

/* ---- verify ---- */

typedef struct
{
  FpPrint *print;
  gint32 score;
} VerifyData;

static void
verify_thread_func (GTask *task, gpointer source, gpointer task_data,
                    GCancellable *cancellable)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (source);
  VerifyData *vd = task_data;
  g_autoptr(GError) error = NULL;
  g_autoptr(GVariant) data = NULL;
  GoodixChicagoRuntimeProbe *probes[2] = { NULL, NULL };
  gint32 best = G_MININT32;

  if (!gx_dev_capture_probes (&self->dev, &probes[0], &probes[1], &error))
    {
      g_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  data = print_data_get (vd->print);
  if (data)
    {
      for (int i = 0; i < 2; i++)
        {
          GoodixChicagoMatchTemplateResult r = { 0 };
          g_autoptr(GError) merr = NULL;

          if (!probes[i])
            continue;
          if (gx_chicago_match (&self->dev.chicago, probes[i], data, &r,
                                &merr))
            {
              fp_info ("verify: chicago score %d (%s frame)", r.score,
                       i == 0 ? "first" : "second");
              if (r.score > best)
                best = r.score;
            }
          else
            {
              fp_warn ("verify: match failed (%s)",
                       merr ? merr->message : "unknown");
            }
        }
    }

  goodix_chicago_runtime_probe_free (probes[0]);
  goodix_chicago_runtime_probe_free (probes[1]);
  vd->score = best;
  g_task_return_boolean (task, TRUE);
}

static void
verify_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  VerifyData *vd = user_data;
  g_autoptr(GError) error = NULL;

  g_task_propagate_boolean (G_TASK (res), &error);
  if (error)
    {
      GError *mapped = maybe_retry_error (g_steal_pointer (&error));
      if (mapped->domain == FP_DEVICE_RETRY)
        {
          fpi_device_verify_report (dev, FPI_MATCH_ERROR, NULL, mapped);
          fpi_device_verify_complete (dev, NULL);
        }
      else
        {
          fpi_device_verify_complete (dev, mapped);
        }
      return;
    }

  {
    gboolean match = vd->score > 0;

    fp_info ("verify: best chicago score %d - %s", vd->score,
             match ? "match" : "no match");
    fpi_device_verify_report (dev, match ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL,
                              NULL, NULL);
  }
  fpi_device_verify_complete (dev, NULL);
}

static void
dev_verify (FpDevice *dev)
{
  VerifyData *vd = g_new0 (VerifyData, 1);
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);
  GTask *task;

  fpi_device_get_verify_data (dev, &vd->print);
  guide_write (self, "verify", "press");
  task = g_task_new (dev, NULL, verify_done, vd);
  g_task_set_task_data (task, vd, g_free);
  g_task_run_in_thread (task, verify_thread_func);
  g_object_unref (task);
}

/* ---- identify ---- */

typedef struct
{
  GPtrArray *prints;
  FpPrint *match;
  gint32 best;
} IdentifyData;

static void
identify_data_free (IdentifyData *id)
{
  g_clear_pointer (&id->prints, g_ptr_array_unref);
  g_free (id);
}

static void
identify_thread_func (GTask *task, gpointer source, gpointer task_data,
                      GCancellable *cancellable)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (source);
  IdentifyData *id = task_data;
  g_autoptr(GError) error = NULL;
  GoodixChicagoRuntimeProbe *probes[2] = { NULL, NULL };
  gint32 best = G_MININT32;

  if (!gx_dev_capture_probes (&self->dev, &probes[0], &probes[1], &error))
    {
      g_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  id->best = G_MININT32;
  id->match = NULL;
  for (guint i = 0; i < id->prints->len; i++)
    {
      FpPrint *p = g_ptr_array_index (id->prints, i);
      g_autoptr(GVariant) data = print_data_get (p);

      if (!data)
        continue;
      for (int pi = 0; pi < 2; pi++)
        {
          GoodixChicagoMatchTemplateResult r = { 0 };
          g_autoptr(GError) merr = NULL;

          if (!probes[pi])
            continue;
          if (!gx_chicago_match (&self->dev.chicago, probes[pi], data, &r,
                                 &merr))
            {
              fp_warn ("identify: match failed (%s)",
                       merr ? merr->message : "unknown");
              continue;
            }
          fp_info ("identify: print %u score %d (%s frame)", i, r.score,
                   pi == 0 ? "first" : "second");
          if (r.score > 0 && (id->match == NULL || r.score > best))
            {
              best = r.score;
              id->match = p;
            }
        }
    }
  if (id->match)
    id->best = best;

  goodix_chicago_runtime_probe_free (probes[0]);
  goodix_chicago_runtime_probe_free (probes[1]);
  g_task_return_boolean (task, TRUE);
}

static void
identify_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  IdentifyData *id = user_data;
  g_autoptr(GError) error = NULL;

  g_task_propagate_boolean (G_TASK (res), &error);
  if (error)
    {
      GError *mapped = maybe_retry_error (g_steal_pointer (&error));
      if (mapped->domain == FP_DEVICE_RETRY)
        {
          fpi_device_identify_report (dev, NULL, NULL, mapped);
          fpi_device_identify_complete (dev, NULL);
        }
      else
        {
          fpi_device_identify_complete (dev, mapped);
        }
      return;
    }

  fp_info ("identify: best chicago score %d - %s", id->best,
           id->match ? "match" : "no match");
  fpi_device_identify_report (dev, id->match, NULL, NULL);
  fpi_device_identify_complete (dev, NULL);
}

static void
dev_identify (FpDevice *dev)
{
  IdentifyData *id = g_new0 (IdentifyData, 1);
  GTask *task;

  fpi_device_get_identify_data (dev, &id->prints);
  g_ptr_array_ref (id->prints);

  /* fprintd runs an identify before every enrollment for duplicate
   * detection; with an empty gallery there is nothing to match against,
   * so don't make the user press the sensor for it. */
  if (id->prints->len == 0)
    {
      fp_info ("identify: empty gallery, nothing to match");
      fpi_device_identify_report (dev, NULL, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
      identify_data_free (id);
      return;
    }

  task = g_task_new (dev, NULL, identify_done, id);
  g_task_set_task_data (task, id, (GDestroyNotify) identify_data_free);
  g_task_run_in_thread (task, identify_thread_func);
  g_object_unref (task);
}

/* ---- probe + class ---- */

static const FpIdEntry driver_ids[] = {
  { .udev_types = FPI_DEVICE_UDEV_SUBTYPE_SPIDEV, .spi_acpi_id = "GXFP5120" },
  { .udev_types = 0 }
};

static void
dev_probe (FpDevice *dev)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (dev);
  g_autofree gchar *udev_spi = NULL;
  const char *env = g_getenv ("GXFP5120_SPIDEV");
  const char *spi;

  g_object_get (dev, "fpi-udev-data-spidev", &udev_spi, NULL);
  if (env && *env)
    spi = env;
  else if (udev_spi && *udev_spi)
    spi = udev_spi;
  else
    spi = "/dev/spidev0.0";

  if (g_file_test (spi, G_FILE_TEST_EXISTS))
    {
      self->spidev_path = g_strdup (spi);
      fpi_device_probe_complete (dev, "gxfp5120-spi", NULL, NULL);
    }
  else
    {
      fpi_device_probe_complete (
        dev, NULL, NULL,
        fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
    }
}

static void
fpi_device_gxfp5120_finalize (GObject *object)
{
  FpiDeviceGxfp5120 *self = FPI_DEVICE_GXFP5120 (object);

  g_clear_pointer (&self->deferred_probe, goodix_chicago_runtime_probe_free);
  g_clear_pointer (&self->enroll, goodix_chicago_enrollment_free);
  gx_dev_close (&self->dev);
  gx_tls_clear (&self->dev.tls);
  g_clear_pointer (&self->dev.spi_path, g_free);
  g_clear_pointer (&self->dev.gpio_path, g_free);
  g_clear_pointer (&self->spidev_path, g_free);

  G_OBJECT_CLASS (fpi_device_gxfp5120_parent_class)->finalize (object);
}

static void
fpi_device_gxfp5120_init (FpiDeviceGxfp5120 *self)
{
  g_atomic_int_set (&self->dev.cancelled, 0);
}

static void
fpi_device_gxfp5120_class_init (FpiDeviceGxfp5120Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = fpi_device_gxfp5120_finalize;

  dev_class->id = "gxfp5120";
  dev_class->full_name = "Goodix GXFP5120 (ITE EC SPI)";
  dev_class->type = FP_DEVICE_TYPE_UDEV;
  dev_class->id_table = driver_ids;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = GX_ENROLL_STAGES;

  dev_class->probe = dev_probe;
  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = dev_enroll;
  dev_class->verify = dev_verify;
  dev_class->identify = dev_identify;
  dev_class->cancel = dev_cancel;

  fpi_device_class_auto_initialize_features (dev_class);
}
