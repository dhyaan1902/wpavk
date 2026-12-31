#ifndef CLI_UTILS_H
#define CLI_UTILS_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Time / ETA / u128 formatting
// ---------------------------------------------------------------------------

static inline void format_duration(double secs, char *buf, size_t sz) {
    if (secs < 0.0 || secs > 3.15e12) {
        snprintf(buf, sz, "years");
        return;
    }
    uint64_t s = (uint64_t)(secs + 0.5);
    uint64_t days = s / 86400ull;
    s %= 86400ull;
    uint64_t hrs = s / 3600ull;
    s %= 3600ull;
    uint64_t mins = s / 60ull;
    s %= 60ull;

    if (days >= 365) {
        snprintf(buf, sz, "%llu years, %llu days",
                 (unsigned long long)(days / 365),
                 (unsigned long long)(days % 365));
    } else if (days > 0) {
        snprintf(buf, sz, "%llu day%s, %llu hour%s",
                 (unsigned long long)days, days == 1 ? "" : "s",
                 (unsigned long long)hrs, hrs == 1 ? "" : "s");
    } else if (hrs > 0) {
        snprintf(buf, sz, "%llu hour%s, %llu min%s",
                 (unsigned long long)hrs, hrs == 1 ? "" : "s",
                 (unsigned long long)mins, mins == 1 ? "" : "s");
    } else if (mins > 0) {
        snprintf(buf, sz, "%llu min%s, %llu sec%s",
                 (unsigned long long)mins, mins == 1 ? "" : "s",
                 (unsigned long long)s, s == 1 ? "" : "s");
    } else {
        snprintf(buf, sz, "%llu sec%s", (unsigned long long)s, s == 1 ? "" : "s");
    }
}

static inline void format_walltime(time_t t, char *buf, size_t sz) {
    struct tm lt;
    localtime_r(&t, &lt);
    strftime(buf, sz, "%a %b %d %H:%M:%S %Y", &lt);
}

static inline void print_u128( __uint128_t v, char *buf, size_t sz) {
    if (v == 0) {
        snprintf(buf, sz, "0");
        return;
    }
    char tmp[64];
    int n = 0;
    while (v > 0 && n < 63) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    size_t pos = 0;
    while (n > 0 && pos + 1 < sz) buf[pos++] = tmp[--n];
    buf[pos] = '\0';
}

static inline int parse_u128(const char *s, __uint128_t *out) {
    if (!s || !*s) return -1;
    __uint128_t v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        __uint128_t prev = v;
        v = v * 10 + (uint32_t)(*s - '0');
        if (v < prev) return -1;
    }
    *out = v;
    return 0;
}

static inline void format_bytes_preview(const uint8_t *b, size_t len,
                                        char *buf, size_t sz) {
    if (sz == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1 < sz; i++) {
        buf[pos++] = (b[i] >= 0x20 && b[i] < 0x7f) ? (char)b[i] : '.';
    }
    buf[pos] = '\0';
}

// ---------------------------------------------------------------------------
// Non-blocking terminal input (hashcat keys: s / p / q)
// ---------------------------------------------------------------------------

typedef struct {
    int active;
    struct termios orig;
    int orig_flags;
} TermState;

static inline void term_init(TermState *ts) {
    memset(ts, 0, sizeof(*ts));
    if (!isatty(STDIN_FILENO)) return;
    if (tcgetattr(STDIN_FILENO, &ts->orig) != 0) return;

    struct termios raw = ts->orig;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) return;

    ts->orig_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (ts->orig_flags >= 0) {
        fcntl(STDIN_FILENO, F_SETFL, ts->orig_flags | O_NONBLOCK);
    }
    ts->active = 1;
}

static inline void term_restore(TermState *ts) {
    if (!ts->active) return;
    tcsetattr(STDIN_FILENO, TCSANOW, &ts->orig);
    if (ts->orig_flags >= 0) {
        fcntl(STDIN_FILENO, F_SETFL, ts->orig_flags);
    }
    ts->active = 0;
}

// Returns pressed key char, or 0 if nothing waiting.
static inline int term_poll_key(const TermState *ts) {
    if (!ts->active) return 0;
    unsigned char ch = 0;
    ssize_t n = read(STDIN_FILENO, &ch, 1);
    return (n == 1) ? (int)ch : 0;
}

// ---------------------------------------------------------------------------
// .hcmask queue parser (supports plain masks and CSV cs1,cs2,cs3,cs4,mask)
// ---------------------------------------------------------------------------

typedef struct {
    char *line;
    char *cs[4]; // optional per-entry custom charsets (from .hcmask CSV)
    char *mask;
} MaskEntry;

typedef struct {
    MaskEntry *items;
    size_t len;
    size_t cap;
} MaskQueue;

static inline void mask_queue_free(MaskQueue *q) {
    for (size_t i = 0; i < q->len; i++) {
        free(q->items[i].line);
    }
    free(q->items);
    memset(q, 0, sizeof(*q));
}

static inline void mask_queue_push_raw(MaskQueue *q, const char *raw) {
    if (q->len == q->cap) {
        size_t ncap = q->cap ? q->cap * 2 : 16;
        MaskEntry *ni = realloc(q->items, ncap * sizeof(MaskEntry));
        if (!ni) {
            fprintf(stderr, "error: out of memory\n");
            exit(1);
        }
        q->items = ni;
        q->cap = ncap;
    }
    MaskEntry *e = &q->items[q->len++];
    memset(e, 0, sizeof(*e));
    e->line = strdup(raw);
    if (!e->line) {
        fprintf(stderr, "error: out of memory\n");
        exit(1);
    }

    // Check if hashcat CSV format: cs1,[cs2,[cs3,[cs4,]]]mask
    char *parts[5];
    int np = 0;
    char *cur = e->line;
    while (np < 5) {
        parts[np++] = cur;
        char *comma = strchr(cur, ',');
        if (!comma) break;
        *comma = '\0';
        cur = comma + 1;
    }
    if (np >= 2) {
        for (int i = 0; i < np - 1; i++) {
            if (parts[i][0] != '\0') e->cs[i] = parts[i];
        }
        e->mask = parts[np - 1];
    } else {
        e->mask = e->line;
    }
}

static inline int is_regular_file(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static inline int mask_queue_load_file(MaskQueue *q, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) != -1) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }
        if (n == 0 || line[0] == '#') continue;
        mask_queue_push_raw(q, line);
    }
    free(line);
    fclose(f);
    return (q->len > 0) ? 0 : -1;
}

// ---------------------------------------------------------------------------
// Directory helpers + Potfile + Session Restore
// ---------------------------------------------------------------------------

static inline void ensure_dir(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static inline void default_state_dir(char *buf, size_t sz) {
    const char *home = getenv("HOME");
    if (home && *home) {
        snprintf(buf, sz, "%s/.local/share/wpavk", home);
    } else {
        snprintf(buf, sz, ".");
    }
}

static inline void default_potfile_path(char *buf, size_t sz) {
    char dir[480];
    default_state_dir(dir, sizeof(dir));
    snprintf(buf, sz, "%s/wpavk.potfile", dir);
}

static inline void default_restore_path(const char *session, char *buf,
                                        size_t sz) {
    char dir[440];
    default_state_dir(dir, sizeof(dir));
    snprintf(buf, sz, "%s/%.60s.restore", dir, session);
}

static inline void trim_line(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

// Returns 1 if hash line is found in potfile (copies password to out_pw), else 0.
static inline int potfile_lookup(const char *pot_path, const char *hash_line,
                                 char *out_pw, size_t out_sz) {
    FILE *f = fopen(pot_path, "r");
    if (!f) return 0;
    size_t hlen = strlen(hash_line);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int found = 0;
    while ((n = getline(&line, &cap, f)) != -1) {
        trim_line(line);
        if (strncmp(line, hash_line, hlen) == 0 && line[hlen] == ':') {
            snprintf(out_pw, out_sz, "%s", line + hlen + 1);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(f);
    return found;
}

static inline void potfile_append(const char *pot_path, const char *hash_line,
                                  const uint8_t *pw, size_t pw_len) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", pot_path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        ensure_dir(dir);
    }
    FILE *f = fopen(pot_path, "a");
    if (!f) return;
    fprintf(f, "%s:", hash_line);
    int printable = 1;
    for (size_t i = 0; i < pw_len; i++) {
        if (pw[i] < 0x20 || pw[i] >= 0x7f) {
            printable = 0;
            break;
        }
    }
    if (printable) {
        fwrite(pw, 1, pw_len, f);
    } else {
        fprintf(f, "$HEX[");
        for (size_t i = 0; i < pw_len; i++) fprintf(f, "%02x", pw[i]);
        fprintf(f, "]");
    }
    fprintf(f, "\n");
    fclose(f);
}

typedef struct {
    char mode[16];     // "mask", "hcmask", "wordlist"
    char hs_path[1024];
    char target[1024]; // mask string, .hcmask path, or wordlist path
    char cs[4][256];
    size_t queue_idx;
    __uint128_t pos;   // mask index or wordlist word count
    uint64_t tested;
    double elapsed_prev;
    uint32_t batch_size;
} RestoreState;

static inline int restore_save(const char *path, const RestoreState *rs) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        ensure_dir(dir);
    }
    char tmp[1050];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;

    char pos_buf[64];
    print_u128(rs->pos, pos_buf, sizeof(pos_buf));
    fprintf(f, "version=1\n");
    fprintf(f, "mode=%s\n", rs->mode);
    fprintf(f, "hs_path=%s\n", rs->hs_path);
    fprintf(f, "target=%s\n", rs->target);
    for (int i = 0; i < 4; i++) {
        if (rs->cs[i][0]) fprintf(f, "cs%d=%s\n", i + 1, rs->cs[i]);
    }
    fprintf(f, "queue_idx=%zu\n", rs->queue_idx);
    fprintf(f, "pos=%s\n", pos_buf);
    fprintf(f, "tested=%llu\n", (unsigned long long)rs->tested);
    fprintf(f, "elapsed=%.6f\n", rs->elapsed_prev);
    fprintf(f, "batch=%u\n", rs->batch_size);
    fclose(f);
    return rename(tmp, path);
}

static inline int restore_load(const char *path, RestoreState *rs) {
    memset(rs, 0, sizeof(*rs));
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[1200];
    while (fgets(line, sizeof(line), f)) {
        trim_line(line);
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "mode") == 0) snprintf(rs->mode, sizeof(rs->mode), "%s", v);
        else if (strcmp(k, "hs_path") == 0) snprintf(rs->hs_path, sizeof(rs->hs_path), "%s", v);
        else if (strcmp(k, "target") == 0) snprintf(rs->target, sizeof(rs->target), "%s", v);
        else if (strcmp(k, "cs1") == 0) snprintf(rs->cs[0], sizeof(rs->cs[0]), "%s", v);
        else if (strcmp(k, "cs2") == 0) snprintf(rs->cs[1], sizeof(rs->cs[1]), "%s", v);
        else if (strcmp(k, "cs3") == 0) snprintf(rs->cs[2], sizeof(rs->cs[2]), "%s", v);
        else if (strcmp(k, "cs4") == 0) snprintf(rs->cs[3], sizeof(rs->cs[3]), "%s", v);
        else if (strcmp(k, "queue_idx") == 0) rs->queue_idx = (size_t)strtoull(v, NULL, 10);
        else if (strcmp(k, "pos") == 0) parse_u128(v, &rs->pos);
        else if (strcmp(k, "tested") == 0) rs->tested = strtoull(v, NULL, 10);
        else if (strcmp(k, "elapsed") == 0) rs->elapsed_prev = strtod(v, NULL);
        else if (strcmp(k, "batch") == 0) rs->batch_size = (uint32_t)strtoul(v, NULL, 10);
    }
    fclose(f);
    return (rs->mode[0] && rs->hs_path[0] && rs->target[0]) ? 0 : -1;
}

#endif
