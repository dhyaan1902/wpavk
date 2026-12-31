#ifndef HC22000_H
#define HC22000_H

#include "sha1_cpu.h"
#include <stdio.h>
#include <stdlib.h>

typedef enum {
    HASH_PMKID = 1,
    HASH_EAPOL = 2,
} HashKind;

typedef struct {
    HashKind kind;
    uint8_t mic[16];
    uint8_t ap[6];
    uint8_t sta[6];
    uint8_t essid[32];
    size_t essid_len;
    // Pre-built PRF input (without the trailing 1-byte counter), EAPOL only:
    // "Pairwise key expansion\0" || min(AP,STA) || max(AP,STA) || min(AN,SN) || max(AN,SN)
    uint8_t prf_base[99];
    size_t prf_base_len;
    uint8_t *eapol;
    size_t eapol_len;
} Handshake;

static inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int hex_decode_into(const char *s, size_t slen, uint8_t *out,
                                  size_t max_out, size_t *out_len) {
    if (slen % 2 != 0) return -1;
    size_t n = slen / 2;
    if (n > max_out) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

static inline void handshake_free(Handshake *hs) {
    free(hs->eapol);
    hs->eapol = NULL;
    hs->eapol_len = 0;
}

static inline int handshake_parse(const char *line, Handshake *hs,
                                  char *err, size_t err_sz) {
    memset(hs, 0, sizeof(*hs));

    // Duplicate and trim trailing whitespace.
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                       line[len - 1] == ' ' || line[len - 1] == '\t')) {
        len--;
    }
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        snprintf(err, err_sz, "out of memory");
        return -1;
    }
    memcpy(copy, line, len);
    copy[len] = '\0';

    // Split on '*'.
    char *parts[12];
    int nparts = 0;
    char *cur = copy;
    while (nparts < 12) {
        parts[nparts++] = cur;
        char *star = strchr(cur, '*');
        if (!star) break;
        *star = '\0';
        cur = star + 1;
    }

    if (nparts < 9 || strcmp(parts[0], "WPA") != 0) {
        snprintf(err, err_sz, "not a valid WPA HC22000 line");
        free(copy);
        return -1;
    }

    if (strcmp(parts[1], "01") == 0) {
        hs->kind = HASH_PMKID;
    } else if (strcmp(parts[1], "02") == 0) {
        hs->kind = HASH_EAPOL;
    } else {
        snprintf(err, err_sz, "unsupported hash type WPA*%s", parts[1]);
        free(copy);
        return -1;
    }

    size_t n = 0;
    if (hex_decode_into(parts[2], strlen(parts[2]), hs->mic, 16, &n) != 0 ||
        n != 16) {
        snprintf(err, err_sz, "expected 16-byte MIC/PMKID");
        free(copy);
        return -1;
    }
    if (hex_decode_into(parts[3], strlen(parts[3]), hs->ap, 6, &n) != 0 ||
        n != 6 ||
        hex_decode_into(parts[4], strlen(parts[4]), hs->sta, 6, &n) != 0 ||
        n != 6) {
        snprintf(err, err_sz, "MAC_AP and MAC_STA must be 6 bytes");
        free(copy);
        return -1;
    }
    if (hex_decode_into(parts[5], strlen(parts[5]), hs->essid, 32,
                        &hs->essid_len) != 0) {
        snprintf(err, err_sz, "invalid ESSID hex (max 32 bytes)");
        free(copy);
        return -1;
    }

    if (hs->kind == HASH_EAPOL) {
        uint8_t anonce[32];
        if (hex_decode_into(parts[6], strlen(parts[6]), anonce, 32, &n) != 0 ||
            n != 32) {
            snprintf(err, err_sz, "expected 32-byte ANonce");
            free(copy);
            return -1;
        }
        size_t ehex = strlen(parts[7]);
        size_t elen = ehex / 2;
        if (ehex % 2 != 0 || elen < 99) {
            snprintf(err, err_sz, "EAPOL frame too short or invalid hex");
            free(copy);
            return -1;
        }
        hs->eapol = (uint8_t *)malloc(elen);
        if (!hs->eapol) {
            snprintf(err, err_sz, "out of memory");
            free(copy);
            return -1;
        }
        if (hex_decode_into(parts[7], ehex, hs->eapol, elen, &hs->eapol_len) !=
            0) {
            snprintf(err, err_sz, "invalid EAPOL hex");
            handshake_free(hs);
            free(copy);
            return -1;
        }

        const uint8_t *snonce = hs->eapol + 17;
        size_t pos = 0;
        memcpy(hs->prf_base + pos, "Pairwise key expansion", 22);
        pos += 22;
        hs->prf_base[pos++] = 0;
        if (memcmp(hs->ap, hs->sta, 6) <= 0) {
            memcpy(hs->prf_base + pos, hs->ap, 6);
            pos += 6;
            memcpy(hs->prf_base + pos, hs->sta, 6);
            pos += 6;
        } else {
            memcpy(hs->prf_base + pos, hs->sta, 6);
            pos += 6;
            memcpy(hs->prf_base + pos, hs->ap, 6);
            pos += 6;
        }
        if (memcmp(anonce, snonce, 32) <= 0) {
            memcpy(hs->prf_base + pos, anonce, 32);
            pos += 32;
            memcpy(hs->prf_base + pos, snonce, 32);
            pos += 32;
        } else {
            memcpy(hs->prf_base + pos, snonce, 32);
            pos += 32;
            memcpy(hs->prf_base + pos, anonce, 32);
            pos += 32;
        }
        hs->prf_base_len = pos;
    }

    free(copy);
    return 0;
}

static inline int handshake_verify_pmk(const Handshake *hs,
                                       const uint8_t pmk[32]) {
    if (hs->kind == HASH_EAPOL) {
        uint8_t zero = 0;
        BytePart p1[2] = {{hs->prf_base, hs->prf_base_len}, {&zero, 1}};
        uint8_t kck_full[20];
        hmac_sha1_parts(pmk, 32, p1, 2, kck_full);

        BytePart p2[1] = {{hs->eapol, hs->eapol_len}};
        uint8_t mic[20];
        hmac_sha1_parts(kck_full, 16, p2, 1, mic);
        return memcmp(mic, hs->mic, 16) == 0;
    } else {
        static const uint8_t label[] = "PMK Name";
        BytePart p[3] = {{label, 8}, {hs->ap, 6}, {hs->sta, 6}};
        uint8_t h[20];
        hmac_sha1_parts(pmk, 32, p, 3, h);
        return memcmp(h, hs->mic, 16) == 0;
    }
}

static inline void handshake_print(const Handshake *hs) {
    printf("Target: %s ap=%02x%02x%02x%02x%02x%02x sta=%02x%02x%02x%02x%02x%02x essid=\"",
           hs->kind == HASH_PMKID ? "PMKID" : "EAPOL", hs->ap[0], hs->ap[1],
           hs->ap[2], hs->ap[3], hs->ap[4], hs->ap[5], hs->sta[0], hs->sta[1],
           hs->sta[2], hs->sta[3], hs->sta[4], hs->sta[5]);
    for (size_t i = 0; i < hs->essid_len; i++) {
        uint8_t c = hs->essid[i];
        putchar((c >= 0x20 && c < 0x7f) ? (int)c : '.');
    }
    printf("\"\n");
}

#endif
