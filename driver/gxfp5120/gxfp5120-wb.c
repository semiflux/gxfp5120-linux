/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * GXFP5120 — PSK whitebox container for the MCU production write command.
 *
 * Layout (102 bytes):
 *   HMAC-SHA256(32) | 02 ff | 20 00 00 00 | h16(16) | ct(32) | tag(16)
 *
 *   h16   = SHA256(02 ff | 20 00 00 00 | psk[0:8] | (03 00 00 00)x16)[0:16]
 *   ct/tag = AES-256-GCM(key, iv=h16, aad, psk[32])
 *   HMAC  = HMAC-SHA256(hmac_key, 02 ff | 20 00 00 00 | ct | tag)
 *
 * Algorithm and constants recovered from the vendor gfspi.dll
 * (FUN_180006750) and checked byte-for-byte against the open reference
 * gdix51c0 whitebox implementation and against our own DLL under Unicorn.
 * The container lets the MCU verify and decrypt the PSK; the plaintext
 * PSK itself never leaves the host except inside this container.
 */
#include "gxfp5120.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <string.h>

static const uint8_t wb_kbuf[48] = {
    0x58, 0xf0, 0x13, 0xee, 0xb7, 0xe2, 0x16, 0xe2,
    0xc1, 0xcd, 0x0e, 0x8f, 0xff, 0xa7, 0xdb, 0xd6,
    0x79, 0x9c, 0xd9, 0x2a, 0xa1, 0x49, 0x01, 0x3e,
    0xa0, 0xe9, 0xf9, 0xfd, 0x7d, 0xc6, 0xd9, 0x4e,
    0x3e, 0xf6, 0x3a, 0x75, 0x98, 0xc2, 0xa4, 0x93,
    0x31, 0x29, 0xe8, 0x71, 0xea, 0x03, 0x04, 0x3b,
};

static const uint8_t wb_aad[16] = {
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
    0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
};

static int
sha256_buf (const uint8_t *in, size_t len, uint8_t out[32])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new ();
    unsigned int n = 0;

    if (!c)
        return -1;
    if (EVP_DigestInit_ex (c, EVP_sha256 (), NULL) != 1 ||
        EVP_DigestUpdate (c, in, len) != 1 ||
        EVP_DigestFinal_ex (c, out, &n) != 1 || n != 32) {
        EVP_MD_CTX_free (c);
        return -1;
    }
    EVP_MD_CTX_free (c);
    return 0;
}

int
gx_wb_wrap (const uint8_t psk[32], uint8_t out[GX_WB_LEN])
{
    uint8_t hin[78], h16[16], hfull[32];
    uint8_t ct[32], tag[16];
    uint8_t body[54], front[32];
    EVP_CIPHER_CTX *c = NULL;
    unsigned int n = 0;
    int ok = 0, n1 = 0, n2 = 0;

    /* h16 = SHA256(hdr || len || psk[0:8] || (03 00 00 00) x16)[0:16] */
    memcpy (hin, "\x02\xff\x20\x00\x00\x00", 6);
    memcpy (hin + 6, psk, 8);
    for (size_t i = 14; i < sizeof (hin); i += 4) {
        hin[i] = 0x03;
        hin[i + 1] = hin[i + 2] = hin[i + 3] = 0x00;
    }
    if (sha256_buf (hin, sizeof (hin), hfull) < 0)
        return -1;
    memcpy (h16, hfull, sizeof (h16));

    c = EVP_CIPHER_CTX_new ();
    if (!c)
        return -1;
    if (EVP_EncryptInit_ex (c, EVP_aes_256_gcm (), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl (c, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
        EVP_EncryptInit_ex (c, NULL, NULL, wb_kbuf, h16) == 1 &&
        EVP_EncryptUpdate (c, NULL, &n1, wb_aad, sizeof (wb_aad)) == 1 &&
        EVP_EncryptUpdate (c, ct, &n1, psk, 32) == 1 &&
        EVP_EncryptFinal_ex (c, ct + n1, &n2) == 1 &&
        EVP_CIPHER_CTX_ctrl (c, EVP_CTRL_GCM_GET_TAG, sizeof (tag), tag) == 1 &&
        n1 == 32 && n2 == 0)
        ok = 1;
    EVP_CIPHER_CTX_free (c);
    if (!ok)
        return -1;

    /* body = 02 ff | 20 00 00 00 | ct | tag (54 bytes) */
    memcpy (body, "\x02\xff\x20\x00\x00\x00", 6);
    memcpy (body + 6, ct, sizeof (ct));
    memcpy (body + 6 + sizeof (ct), tag, sizeof (tag));

    if (!HMAC (EVP_sha256 (), wb_kbuf + 16, 32, body, sizeof (body),
               front, &n) || n != 32)
        return -1;

    memcpy (out, front, sizeof (front));
    memcpy (out + 32, body, 6);          /* 02 ff 20 00 00 00 */
    memcpy (out + 38, h16, sizeof (h16));
    memcpy (out + 54, ct, sizeof (ct));
    memcpy (out + 86, tag, sizeof (tag));
    return 0;
}

void
gx_wb_hash (const uint8_t wb[GX_WB_LEN], uint8_t out[32])
{
    if (sha256_buf (wb, GX_WB_LEN, out) < 0)
        memset (out, 0, 32);
}

int
gx_random_bytes (uint8_t *out, size_t n)
{
    FILE *f = fopen ("/dev/urandom", "rb");
    size_t r;

    if (!f)
        return -1;
    r = fread (out, 1, n, f);
    fclose (f);
    return r == n ? 0 : -1;
}
