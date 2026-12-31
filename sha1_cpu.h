#ifndef SHA1_CPU_H
#define SHA1_CPU_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline uint32_t sha1_rol(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void sha1_compress_block(uint32_t h[5], const uint8_t block[64]) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) {
        w[i] = load_be32(block + i * 4);
    }

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint32_t idx = (uint32_t)i & 15u;
            wi = sha1_rol(w[((uint32_t)i - 3u) & 15u] ^
                              w[((uint32_t)i - 8u) & 15u] ^
                              w[((uint32_t)i - 14u) & 15u] ^ w[idx],
                          1u);
            w[idx] = wi;
        }
        uint32_t f, k;
        if (i < 20) {
            f = d ^ (b & (c ^ d));
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (d & (b | c));
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        uint32_t t = sha1_rol(a, 5u) + f + e + k + wi;
        e = d;
        d = c;
        c = sha1_rol(b, 30u);
        b = a;
        a = t;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

typedef struct {
    uint32_t h[5];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_len;
} Sha1Ctx;

static inline void sha1_init_ctx(Sha1Ctx *ctx) {
    ctx->h[0] = 0x67452301u;
    ctx->h[1] = 0xefcdab89u;
    ctx->h[2] = 0x98badcfeu;
    ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xc3d2e1f0u;
    ctx->buf_len = 0;
    ctx->total_len = 0;
}

static inline void sha1_update(Sha1Ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += len;
    if (ctx->buf_len > 0) {
        size_t need = 64 - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, need);
        sha1_compress_block(ctx->h, ctx->buf);
        ctx->buf_len = 0;
        data += need;
        len -= need;
    }
    while (len >= 64) {
        sha1_compress_block(ctx->h, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static inline void sha1_final(Sha1Ctx *ctx, uint8_t out[20]) {
    uint64_t bits = ctx->total_len * 8ull;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        sha1_compress_block(ctx->h, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    }
    sha1_compress_block(ctx->h, ctx->buf);
    for (int i = 0; i < 5; i++) {
        store_be32(out + i * 4, ctx->h[i]);
    }
}

static inline void sha1_digest(const uint8_t *data, size_t len, uint8_t out[20]) {
    Sha1Ctx ctx;
    sha1_init_ctx(&ctx);
    sha1_update(&ctx, data, len);
    sha1_final(&ctx, out);
}

typedef struct {
    const uint8_t *ptr;
    size_t len;
} BytePart;

static inline void hmac_sha1_parts(const uint8_t *key, size_t key_len,
                                   const BytePart *parts, size_t nparts,
                                   uint8_t out[20]) {
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64) {
        sha1_digest(key, key_len, kblock);
    } else {
        memcpy(kblock, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = kblock[i] ^ 0x36u;
        opad[i] = kblock[i] ^ 0x5cu;
    }

    Sha1Ctx inner;
    sha1_init_ctx(&inner);
    sha1_update(&inner, ipad, 64);
    for (size_t i = 0; i < nparts; i++) {
        sha1_update(&inner, parts[i].ptr, parts[i].len);
    }
    uint8_t ih[20];
    sha1_final(&inner, ih);

    Sha1Ctx outer;
    sha1_init_ctx(&outer);
    sha1_update(&outer, opad, 64);
    sha1_update(&outer, ih, 20);
    sha1_final(&outer, out);
}

#endif
