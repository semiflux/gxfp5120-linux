/*
 * algo_oracle.c — run the vendor matcher (AlgoChicago.dll) under Wine.
 *
 * This is a development oracle only. The shipped Linux driver never loads
 * or links the vendor DLL. It exists to answer one question with the same
 * engine Windows uses: what does the vendor preprocessor and matcher say
 * about our captured frames?
 *
 * Build (Windows x86-64 binary), from this directory:
 *   x86_64-w64-mingw32-gcc -O2 algo_oracle.c -o algo_oracle.exe
 * Run (from a directory that contains AlgoChicago.dll):
 *   WINEDEBUG=-all wine algo_oracle.exe ver
 *   WINEDEBUG=-all wine algo_oracle.exe run base.raw ngal frame1.raw ...
 *
 * Frame format: 64 wide x 80 tall, 16-bit little-endian, 10240 bytes.
 * That is the 5120 12-bit sensor words in wire order, zero-extended.
 * See convert-caps.py.
 *
 * The call sequence follows the vendor EngineAdapter path rebuilt in the
 * public oracle of berkekbgz/libfprint-goodix-spi (re/algo-oracle), which
 * targets the same Chicago engine and the same 64x80 geometry.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WIDTH 64
#define HEIGHT 80
#define PIXELS (WIDTH * HEIGHT)
#define RAW_BYTES (PIXELS * 2)
#define IMG_BYTES PIXELS
#define HDR 0x40

#define P(s, o, v)   (*(void **) ((char *) (s) + (o)) = (void *) (v))
#define U16(s, o, v) (*(unsigned short *) ((char *) (s) + (o)) = (unsigned short) (v))
#define U32(s, o, v) (*(unsigned *) ((char *) (s) + (o)) = (unsigned) (v))
#define U8(s, o, v)  (*(unsigned char *) ((char *) (s) + (o)) = (unsigned char) (v))

typedef int (*getver_t) (char *);
typedef int (*ppp_t) (int);
typedef int (*void_int_t) (void);
typedef unsigned (*cal_len_t) (void);
typedef int (*save_cal_t) (void *, unsigned *);
typedef int (*load_cal_t) (void *, unsigned);
typedef int (*prep_init_t) (void *);
typedef int (*setmode_t) (int);
typedef int (*preproc_t) (void *, void *, void *, void *, void *, char, char);
typedef void *(*es_t) (void);
typedef int (*eai_t) (void *, void *, void *, void *, char, void *);
typedef int (*egt_t) (void *, void **);
typedef int (*efin_t) (void *);
typedef int (*idt_t) (void *, void *, void *, int *);
typedef int (*idi_t) (void *, void *, void *, int, int *, int *, void *, int, int, void *, int, int);

static HMODULE h;

static void *
read_file (const char *path, size_t want)
{
    FILE *f = fopen (path, "rb");
    void *buf = calloc (1, want + 1);

    if (!f)
        return NULL;
    if (want) {
        if (fread (buf, 1, want, f) != want) {
            fclose (f);
            free (buf);
            return NULL;
        }
    }
    fclose (f);
    return buf;
}

static int
write_file (const char *path, const void *buf, size_t n)
{
    FILE *f = fopen (path, "wb");
    int ok;

    if (!f)
        return 0;
    ok = fwrite (buf, 1, n, f) == n;
    fclose (f);
    return ok;
}

static void *
get (const char *name)
{
    void *p = (void *) GetProcAddress (h, name);

    if (!p)
        fprintf (stderr, "missing export: %s\n", name);
    return p;
}

static int
cmd_ver (void)
{
    char ver[256] = { 0 };
    getver_t getver = (getver_t) get ("getAlgorithmVersion");

    if (!getver)
        return 1;
    int r = getver (ver);
    printf ("getAlgorithmVersion ret=0x%x version=\"%s\"\n", r, ver);
    return 0;
}

/* Shared setup: load DLL, version, calibration, preprocessor_init(base).
 * Returns 0 on success. Exports needed later are fetched by the caller. */
static int
setup (const char *base_path)
{
    ppp_t ppp;
    void_int_t init_cal;
    cal_len_t cal_len;
    save_cal_t save_cal;
    prep_init_t prep_init;
    unsigned len;
    unsigned short *base;
    char *cfg;
    int ret;
    const char *dump_before = getenv ("DUMP_CAL_BEFORE");
    const char *dump_after = getenv ("DUMP_CAL_AFTER");

    h = LoadLibraryA (getenv ("ALGO_DLL") ? getenv ("ALGO_DLL") : "AlgoChicago.dll");
    if (!h) {
        printf ("LoadLibrary(AlgoChicago.dll) failed: %lu\n",
                (unsigned long) GetLastError ());
        return 1;
    }
    printf ("AlgoChicago.dll loaded at %p\n", (void *) h);

    if (cmd_ver () != 0)
        return 1;

    ppp = (ppp_t) get ("ppp_param_init");
    init_cal = (void_int_t) get ("preprocess_init_calidata");
    cal_len = (cal_len_t) get ("preprocess_get_calidata_len");
    save_cal = (save_cal_t) get ("preprocess_save_calidata");
    prep_init = (prep_init_t) get ("preprocessor_init");
    if (!ppp || !init_cal || !cal_len || !save_cal || !prep_init)
        return 1;

    ret = ppp (12);
    printf ("ppp_param_init(12) ret=0x%x\n", ret);
    if (ret)
        return 1;
    ret = init_cal ();
    printf ("preprocess_init_calidata ret=0x%x\n", ret);
    if (ret)
        return 1;

    len = cal_len ();
    printf ("preprocess_get_calidata_len=0x%x\n", len);
    if (len != 0x224b0) {
        fprintf (stderr, "unexpected calibration length\n");
        return 1;
    }
    if (dump_before) {
        unsigned char *p = calloc (1, len);
        unsigned l = len;
        int sr = p ? save_cal (p, &l) : -1;
        if (sr || l != len || !write_file (dump_before, p, len))
            fprintf (stderr, "could not save default calibration\n");
        else
            printf ("saved default calibration to %s\n", dump_before);
        free (p);
    }

    base = read_file (base_path, RAW_BYTES);
    if (!base) {
        fprintf (stderr, "could not read base raw frame %s\n", base_path);
        return 1;
    }

    cfg = calloc (1, HDR);
    P (cfg, 0x18, base);
    U32 (cfg, 0x24, WIDTH);
    U32 (cfg, 0x28, HEIGHT);
    ret = prep_init (cfg);
    printf ("preprocessor_init(base=%s) ret=0x%x\n", base_path, ret);
    if (ret)
        return 1;

    if (dump_after) {
        unsigned char *p = calloc (1, len);
        unsigned l = len;
        int sr = p ? save_cal (p, &l) : -1;
        if (sr || l != len || !write_file (dump_after, p, len))
            fprintf (stderr, "could not save initialised calibration\n");
        else
            printf ("saved initialised calibration to %s\n", dump_after);
        free (p);
    }

    ret = ((setmode_t) get ("preprocess_set_mode")) (1);
    printf ("preprocess_set_mode(1) ret=0x%x\n", ret);
    return 0;
}

static int
cmd_run (int argc, char **argv)
{
    /* run <base.raw> <ngal> <frames...> */
    const char *base_path;
    int ngal;
    char **frames;
    int nframes;
    preproc_t preprocess;
    es_t enrolStart;
    eai_t enrolAddImage;
    egt_t enrolGetTemplate;
    efin_t enrolFinish;
    idt_t identifytemplate;
    idi_t identifyImage;
    unsigned short *in_raw, *raw;
    unsigned char *enh, *in, *out, *meta, *engine_meta;
    void *s1, *s2, *e1, *e2;
    void *ctx, *tpl = NULL;
    void *galArray[1];
    int i, clear_probe = getenv ("CLEAR_PROBE") != NULL;
    const char *enh_prefix = getenv ("DUMP_ENH_PREFIX");

    if (argc < 4) {
        fprintf (stderr, "usage: %s run <base.raw> <ngal> <frames...>\n", argv[0]);
        return 2;
    }
    base_path = argv[2];
    ngal = atoi (argv[3]);
    frames = &argv[4];
    nframes = argc - 4;
    if (ngal < 1 || ngal > nframes) {
        fprintf (stderr, "bad ngal %d for %d frames\n", ngal, nframes);
        return 2;
    }
    if (setup (base_path) != 0)
        return 1;

    preprocess = (preproc_t) get ("preprocessor");
    enrolStart = (es_t) get ("enrolStart");
    enrolAddImage = (eai_t) get ("enrolAddImage");
    enrolGetTemplate = (egt_t) get ("enrolGetTemplate");
    enrolFinish = (efin_t) get ("enrolFinish");
    identifytemplate = (idt_t) get ("identifytemplate");
    identifyImage = (idi_t) get ("identifyImageWrapper");
    if (!preprocess || !enrolStart || !enrolAddImage || !enrolGetTemplate ||
        !identifytemplate || !identifyImage)
        return 1;

    raw = calloc (1, RAW_BYTES);
    in_raw = calloc (1, RAW_BYTES);
    enh = calloc (1, IMG_BYTES);
    in = calloc (1, HDR);
    out = calloc (1, 0x5000);
    meta = calloc (1, 0x1000);
    engine_meta = calloc (1, 0x10000);
    s1 = calloc (1, 0x8000); s2 = calloc (1, 0x8000);
    e1 = calloc (1, 0x8000); e2 = calloc (1, 0x8000);
    if (!raw || !in_raw || !enh || !in || !out || !meta || !engine_meta ||
        !s1 || !s2 || !e1 || !e2)
        return 1;
    /* EngineAdapter ABI: the matcher reads its context from the feature
     * object at out+0x40, holds an opaque pointer at out+0x4cf8 and a study
     * flag at out+0x431.  Set once; preprocess leaves them alone. */
    P (out, 0x4cf8, engine_meta);
    U8 (out, 0x431, 1);

    ctx = enrolStart ();
    if (!ctx) {
        printf ("enrolStart returned NULL\n");
        return 1;
    }

    for (i = 0; i < nframes; i++) {
        FILE *f = fopen (frames[i], "rb");
        int pr, ar = -1, q, cov;
        unsigned samples = 0, prog = 0;
        char tag[32];

        memset (raw, 0, RAW_BYTES);
        if (!f || fread (raw, 1, RAW_BYTES, f) != RAW_BYTES) {
            printf ("[%02d] could not read %s\n", i, frames[i]);
            if (f) fclose (f);
            continue;
        }
        fclose (f);

        if (clear_probe || i >= ngal) {
            memset (s1, 0, 0x8000);
            memset (s2, 0, 0x8000);
        }
        memset (in, 0, HDR);
        memset (enh, 0, IMG_BYTES);
        P (in, 0x00, raw);
        U16 (in, 0x08, WIDTH);
        U16 (in, 0x0a, HEIGHT);
        U32 (in, 0x14, RAW_BYTES);
        U16 (in, 0x18, 1);
        P (out, 0x00, enh);
        U16 (out, 0x08, WIDTH);
        U16 (out, 0x0a, HEIGHT);
        U32 (out, 0x14, IMG_BYTES);

        pr = preprocess (in, s1, s2, out, meta, 0, 0);
        q = out[0x28]; cov = out[0x29];
        U8 (out, 0x0e, 8);
        U8 (out, 0x0f, 1);
        U16 (out, 0x18, 1);

        sprintf (tag, "g%02d", i);
        printf ("[%s] %-40s pre=0x%x q=%3d cov=%3d st=%u,%u\n",
                tag, frames[i], pr, q, cov, out[0x2a], out[0x2b]);

        if (enh_prefix) {
            char path[512];
            snprintf (path, sizeof (path), "%s_%02d.enh", enh_prefix, i);
            write_file (path, enh, IMG_BYTES);
        }

        if (i < ngal) {
            ar = enrolAddImage (ctx, out, e1, e2, 0, engine_meta);
            samples = *(unsigned short *) ((char *) ctx + 0xa);
            prog = *(unsigned *) ((char *) ctx + 0xc);
            printf ("[GAL] %-40s add=0x%x samples=%u prog=%u%%\n",
                    frames[i], ar, samples, prog);
            if (i == ngal - 1) {
                int gr = enrolGetTemplate (ctx, &tpl);
                unsigned char *inner = tpl ? *(unsigned char **) tpl : NULL;
                galArray[0] = tpl;
                printf ("[GAL] enrolGetTemplate ret=0x%x tpl=%p inner=%p count=%u\n",
                        gr, tpl, (void *) inner,
                        inner ? *(unsigned *) (inner + 0x1c) : 0);
                if (!tpl) {
                    printf ("no gallery template; cannot probe\n");
                    return 1;
                }
            }
        } else {
            int idx = -999, score = -999, rc;
            void *pctx, *ptpl = NULL;
            int tidx = -999, trc;
            int mode = (unsigned char) out[0x2c0];
            int study = (unsigned char) out[0x431];
            void *probe_ctx = out + 0x40;

            memcpy (engine_meta, raw, RAW_BYTES);
            rc = identifyImage (out, probe_ctx, galArray, 1, &idx, &score, meta,
                                0, mode, *(void **) (out + 0x4cf8), study, study);
            printf ("[PRB] %-40s identify rc=0x%x idx=%d score=%d %s\n",
                    frames[i], rc, idx, score,
                    idx >= 0 ? "*** MATCH ***" : "no match");

            pctx = enrolStart ();
            if (pctx) {
                enrolAddImage (pctx, out, e1, e2, 0, engine_meta);
                enrolGetTemplate (pctx, &ptpl);
            }
            trc = ptpl ? identifytemplate (tpl, ptpl, NULL, &tidx) : -1;
            printf ("[TPL] %-40s identifytemplate rc=0x%x idx=%d %s\n",
                    frames[i], trc, tidx,
                    tidx >= 0 ? "*** MATCH ***" : "no match");
        }
    }

    (void) enrolFinish;
    return 0;
}

int
main (int argc, char **argv)
{
    setvbuf (stdout, NULL, _IONBF, 0);
    setvbuf (stderr, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf (stderr, "usage: %s ver|run ...\n", argv[0]);
        return 2;
    }
    if (!strcmp (argv[1], "ver")) {
        h = LoadLibraryA ("AlgoChicago.dll");
        if (!h) {
            printf ("LoadLibrary(AlgoChicago.dll) failed: %lu\n",
                    (unsigned long) GetLastError ());
            return 1;
        }
        printf ("AlgoChicago.dll loaded at %p\n", (void *) h);
        return cmd_ver ();
    }
    if (!strcmp (argv[1], "run"))
        return cmd_run (argc, argv);
    fprintf (stderr, "unknown command %s\n", argv[1]);
    return 2;
}
