// wpavk - Vulkan GPU WPA2-PSK cracker (tuned for Intel HD 4000 / hasvk).
// Hashcat-style CLI: HC22000 (EAPOL + PMKID), masks, .hcmask queues,
// custom charsets (?1..?4), wordlists, potfile, sessions/restore, and
// interactive status/pause/quit controls (s / p / q).

#include "cli_utils.h"
#include "hc22000.h"
#include "pbkdf2_spv.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <vulkan/vulkan.h>

#ifndef LOCAL_SIZE
#define LOCAL_SIZE 256u
#endif

#define VK_CHECK(call)                                                         \
    do {                                                                       \
        VkResult _r = (call);                                                  \
        if (_r != VK_SUCCESS) {                                                \
            fprintf(stderr, "Vulkan error %d at %s:%d: %s\n", _r, __FILE__,    \
                    __LINE__, #call);                                          \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_stop = 1;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void usage(void) {
    fprintf(stderr,
            "wpavk - fast Vulkan GPU WPA2-PSK cracker (mode 22000)\n"
            "\n"
            "USAGE:\n"
            "    wpavk <handshake.hc22000> [ATTACK] [OPTIONS]\n"
            "    wpavk --restore [--session <NAME>]\n"
            "\n"
            "ATTACK (choose one; default: --benchmark 10):\n"
            "    -w, --wordlist <FILE>          Dictionary attack (use - for stdin)\n"
            "    -m, --mask <MASK|FILE.hcmask>  Mask or .hcmask queue file\n"
            "    -b, --benchmark [SECS]         Benchmark generated 8-char candidates\n"
            "\n"
            "CUSTOM CHARSETS (for masks):\n"
            "    -1, --custom-charset1 <CS>     Referenced as ?1 (e.g. ?l?d)\n"
            "    -2, --custom-charset2 <CS>     Referenced as ?2\n"
            "    -3, --custom-charset3 <CS>     Referenced as ?3\n"
            "    -4, --custom-charset4 <CS>     Referenced as ?4\n"
            "\n"
            "SESSION / OUTPUT:\n"
            "        --session <NAME>           Session name (default: wpavk)\n"
            "        --restore                  Resume previous session\n"
            "        --status                   Auto-print status block periodically\n"
            "        --status-timer <SECS>      Seconds between auto-status (default: 10)\n"
            "        --potfile-path <FILE>      Custom potfile path\n"
            "        --potfile-disable          Do not read/write potfile\n"
            "        --show                     Print cracked hash from potfile and exit\n"
            "    -o, --outfile <FILE>           Write cracked hash:password to file\n"
            "    -s, --skip <N>                 Skip first N candidates\n"
            "    -l, --limit <N>                Stop after testing N candidates\n"
            "        --quiet                    Minimal output\n"
            "\n"
            "GPU:\n"
            "    -B, --batch <N>                Candidates per GPU dispatch (default: 4096)\n"
            "    -d, --device <N>               Vulkan device index (default: 0)\n"
            "    -h, --help                     Show this help\n"
            "\n"
            "INTERACTIVE KEYS:\n"
            "    [s]tatus [p]ause [q]uit (saves restore checkpoint)\n"
            "\n"
            "MASK TOKENS:\n"
            "    ?l a-z | ?u A-Z | ?d 0-9 | ?s symbols | ?a ASCII | ?b bytes | ?\? literal ?\n");
    exit(2);
}

// ---------------------------------------------------------------------------
// Mask support (?l ?u ?d ?s ?a ?b ?? ?1..?4)
// ---------------------------------------------------------------------------

typedef struct {
    uint8_t chars[256];
    size_t len;
} Charset;

typedef struct {
    Charset pos[63];
    size_t len;
    __uint128_t total;
    int total_overflow;
} Mask;

static void charset_add_unique(Charset *cs, uint8_t b) {
    for (size_t i = 0; i < cs->len; i++) {
        if (cs->chars[i] == b) return;
    }
    if (cs->len < 256) cs->chars[cs->len++] = b;
}

static int charset_add_builtin(Charset *cs, char tok) {
    switch (tok) {
    case 'l':
        for (uint8_t c = 'a'; c <= 'z'; c++) charset_add_unique(cs, c);
        return 0;
    case 'u':
        for (uint8_t c = 'A'; c <= 'Z'; c++) charset_add_unique(cs, c);
        return 0;
    case 'd':
        for (uint8_t c = '0'; c <= '9'; c++) charset_add_unique(cs, c);
        return 0;
    case 's': {
        const char *sym = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        for (const char *p = sym; *p; p++) charset_add_unique(cs, (uint8_t)*p);
        return 0;
    }
    case 'a':
        for (int c = 0x20; c < 0x7f; c++) charset_add_unique(cs, (uint8_t)c);
        return 0;
    case 'b':
        for (int c = 0; c < 256; c++) charset_add_unique(cs, (uint8_t)c);
        return 0;
    case '?':
        charset_add_unique(cs, '?');
        return 0;
    default:
        return -1;
    }
}

static int charset_compile(const char *spec, Charset *out, char *err,
                           size_t err_sz) {
    memset(out, 0, sizeof(*out));
    size_t slen = strlen(spec);
    for (size_t i = 0; i < slen; i++) {
        if (spec[i] == '?') {
            i++;
            if (i >= slen) {
                snprintf(err, err_sz, "custom charset ends with lone '?'");
                return -1;
            }
            if (charset_add_builtin(out, spec[i]) != 0) {
                snprintf(err, err_sz, "unknown token '?%c' in custom charset",
                         spec[i]);
                return -1;
            }
        } else {
            charset_add_unique(out, (uint8_t)spec[i]);
        }
    }
    if (out->len == 0) {
        snprintf(err, err_sz, "empty custom charset");
        return -1;
    }
    return 0;
}

static int mask_parse(const char *s, const Charset custom[4],
                      const int custom_set[4], Mask *m, char *err,
                      size_t err_sz) {
    memset(m, 0, sizeof(*m));
    size_t i = 0;
    size_t slen = strlen(s);
    while (i < slen) {
        if (m->len >= 63) {
            snprintf(err, err_sz, "mask longer than 63 bytes");
            return -1;
        }
        Charset *cs = &m->pos[m->len++];
        if (s[i] == '?') {
            i++;
            if (i >= slen) {
                snprintf(err, err_sz,
                         "mask ends with a lone '?' (use ?? for literal ?)");
                return -1;
            }
            if (s[i] >= '1' && s[i] <= '4') {
                int idx = s[i] - '1';
                if (!custom_set[idx]) {
                    snprintf(err, err_sz,
                             "mask uses ?%c but custom charset %c is not set",
                             s[i], s[i]);
                    return -1;
                }
                *cs = custom[idx];
            } else if (charset_add_builtin(cs, s[i]) != 0) {
                snprintf(err, err_sz,
                         "unknown mask token '?%c' (use ?? for literal ?)",
                         s[i]);
                return -1;
            }
        } else {
            cs->chars[0] = (uint8_t)s[i];
            cs->len = 1;
        }
        i++;
    }
    if (m->len < 8 || m->len > 63) {
        snprintf(err, err_sz,
                 "mask produces %zu-byte passwords; WPA requires 8..63 bytes",
                 m->len);
        return -1;
    }
    m->total = 1;
    m->total_overflow = 0;
    for (size_t p = 0; p < m->len; p++) {
        __uint128_t prev = m->total;
        m->total *= m->pos[p].len;
        if (m->total / m->pos[p].len != prev) {
            m->total_overflow = 1;
            break;
        }
    }
    return 0;
}

static inline void mask_materialize(const Mask *m, __uint128_t idx,
                                    uint8_t out[64]) {
    for (int p = (int)m->len - 1; p >= 0; p--) {
        const Charset *cs = &m->pos[p];
        size_t r = (size_t)(idx % cs->len);
        idx /= cs->len;
        out[p] = cs->chars[r];
    }
}

static void pack_be_words(const uint8_t *bytes, size_t len, uint32_t out[16]) {
    memset(out, 0, 16 * sizeof(uint32_t));
    if (len > 64) len = 64;
    for (size_t i = 0; i < len; i++) {
        out[i >> 2] |= (uint32_t)bytes[i] << ((3u - (i & 3u)) * 8u);
    }
}

static void unpack_be_pmk(const uint32_t w[8], uint8_t out[32]) {
    for (int i = 0; i < 8; i++) store_be32(out + i * 4, w[i]);
}

static void build_salt_block(const uint8_t *essid, size_t n, uint32_t ctr,
                             uint32_t out[16]) {
    uint8_t bytes[64];
    memset(bytes, 0, sizeof(bytes));
    memcpy(bytes, essid, n);
    bytes[n] = (uint8_t)(ctr >> 24);
    bytes[n + 1] = (uint8_t)(ctr >> 16);
    bytes[n + 2] = (uint8_t)(ctr >> 8);
    bytes[n + 3] = (uint8_t)ctr;
    bytes[n + 4] = 0x80u;
    uint64_t bits = (64ull + (uint64_t)n + 4ull) * 8ull;
    for (int i = 0; i < 8; i++) {
        bytes[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    }
    for (int j = 0; j < 16; j++) out[j] = load_be32(bytes + j * 4);
}

static void bench_word(uint64_t counter, uint8_t out[8]) {
    static const char alpha[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 7; i >= 0; i--) {
        out[i] = (uint8_t)alpha[counter % 62];
        counter /= 62;
    }
}

// ---------------------------------------------------------------------------
// Hashcat-style status printing
// ---------------------------------------------------------------------------

typedef struct {
    const char *session;
    const char *status;
    const Handshake *hs;
    const char *guess_label; // "Guess.Mask" or "Guess.Base"
    const char *guess_value;
    size_t guess_len;
    size_t queue_cur;
    size_t queue_total;
    time_t started_wall;
    double elapsed_total;
    double last_batch_ms;
    uint32_t batch_size;
    uint64_t tested;
    __uint128_t progress_cur;
    __uint128_t progress_total;
    int progress_overflow;
    int has_progress_total;
    const char *cand_first;
    const char *cand_last;
} StatusInfo;

static void print_status(const StatusInfo *s) {
    char t_start_str[64], t_el_str[64];
    format_walltime(s->started_wall, t_start_str, sizeof(t_start_str));
    format_duration(s->elapsed_total, t_el_str, sizeof(t_el_str));

    double rate = (s->elapsed_total > 1e-6) ? (double)s->tested / s->elapsed_total : 0.0;

    printf("\n");
    printf("Session..........: %s\n", s->session);
    printf("Status...........: %s\n", s->status);
    printf("Hash.Mode........: 22000 (WPA-PBKDF2-PMKID+EAPOL)\n");
    printf("Hash.Target......: %s essid=\"", s->hs->kind == HASH_PMKID ? "PMKID" : "EAPOL");
    for (size_t i = 0; i < s->hs->essid_len; i++) {
        uint8_t c = s->hs->essid[i];
        putchar((c >= 0x20 && c < 0x7f) ? (int)c : '.');
    }
    printf("\" (ap=%02x%02x%02x%02x%02x%02x)\n", s->hs->ap[0], s->hs->ap[1],
           s->hs->ap[2], s->hs->ap[3], s->hs->ap[4], s->hs->ap[5]);
    printf("Time.Started.....: %s (%s)\n", t_start_str, t_el_str);

    if (s->has_progress_total && !s->progress_overflow && rate > 1.0 &&
        s->progress_cur < s->progress_total) {
        double rem = (double)(s->progress_total - s->progress_cur) / rate;
        char eta_dur[64], eta_wall[64];
        format_duration(rem, eta_dur, sizeof(eta_dur));
        if (rem < 3.15e10) {
            format_walltime(time(NULL) + (time_t)rem, eta_wall, sizeof(eta_wall));
            printf("Time.Estimated...: %s (%s)\n", eta_wall, eta_dur);
        } else {
            printf("Time.Estimated...: %s\n", eta_dur);
        }
    } else if (s->has_progress_total && s->progress_overflow) {
        printf("Time.Estimated...: > 100000 years\n");
    }

    if (s->guess_value && s->guess_value[0]) {
        char lbl[32];
        snprintf(lbl, sizeof(lbl), "%s", s->guess_label);
        size_t ll = strlen(lbl);
        while (ll < 17) lbl[ll++] = '.';
        lbl[ll] = '\0';
        if (s->guess_len > 0) {
            printf("%s: %s [%zu]\n", lbl, s->guess_value, s->guess_len);
        } else {
            printf("%s: %s\n", lbl, s->guess_value);
        }
    }
    if (s->queue_total > 0) {
        double qpct = ((double)s->queue_cur / (double)s->queue_total) * 100.0;
        printf("Guess.Queue......: %zu/%zu (%.2f%%)\n", s->queue_cur,
               s->queue_total, qpct);
    }

    printf("Speed.#01........: %8.0f H/s (%.2fms) @ Batch:%u Local:%u\n", rate,
           s->last_batch_ms, s->batch_size, LOCAL_SIZE);

    if (s->has_progress_total && !s->progress_overflow && s->progress_total > 0) {
        char cur_s[64], tot_s[64];
        print_u128(s->progress_cur, cur_s, sizeof(cur_s));
        print_u128(s->progress_total, tot_s, sizeof(tot_s));
        double pct = ((double)s->progress_cur / (double)s->progress_total) * 100.0;
        printf("Progress.........: %s/%s (%.2f%%)\n", cur_s, tot_s, pct);
    } else {
        printf("Progress.........: %llu\n", (unsigned long long)s->tested);
    }

    if (s->cand_first && s->cand_last) {
        printf("Candidates.#01...: %s -> %s\n", s->cand_first, s->cand_last);
    }
    printf("\n");
    fflush(stdout);
}

// ---------------------------------------------------------------------------
// Vulkan context
// ---------------------------------------------------------------------------

struct PushParams {
    uint32_t num_cands;
    uint32_t _pad0;
    uint32_t _pad1;
    uint32_t _pad2;
    uint32_t s1[16];
    uint32_t s2[16];
};

typedef struct {
    VkInstance instance;
    VkPhysicalDevice phys;
    VkDevice dev;
    VkQueue queue;
    uint32_t qf_idx;
    VkBuffer pw_buf, out_buf;
    VkDeviceMemory pw_mem, out_mem;
    uint32_t *pw_ptr;
    uint32_t *out_ptr;
    VkDeviceSize pw_bytes, out_bytes;
    VkShaderModule sm;
    VkDescriptorSetLayout dsl;
    VkPipelineLayout pl;
    VkPipeline pipe;
    VkDescriptorPool pool;
    VkDescriptorSet ds;
    VkCommandPool cmd_pool;
    VkCommandBuffer cmd;
    uint32_t batch_size;
    char dev_name[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    struct PushParams params;
} VkCtx;

static uint32_t find_mem_type(const VkPhysicalDeviceMemoryProperties *mp,
                              uint32_t type_bits, VkMemoryPropertyFlags flags) {
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if ((type_bits & (1u << i)) &&
            (mp->memoryTypes[i].propertyFlags & flags) == flags) {
            return i;
        }
    }
    fprintf(stderr, "error: no suitable Vulkan memory type found\n");
    exit(1);
}

static void create_buffer(VkDevice dev,
                          const VkPhysicalDeviceMemoryProperties *mp,
                          VkDeviceSize size, VkBufferUsageFlags usage,
                          VkBuffer *buf, VkDeviceMemory *mem) {
    VkBufferCreateInfo bci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = size,
        .usage = usage,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VK_CHECK(vkCreateBuffer(dev, &bci, NULL, buf));
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(dev, *buf, &req);
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size,
        .memoryTypeIndex = find_mem_type(
            mp, req.memoryTypeBits,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                VK_MEMORY_PROPERTY_HOST_COHERENT_BIT),
    };
    VK_CHECK(vkAllocateMemory(dev, &mai, NULL, mem));
    VK_CHECK(vkBindBufferMemory(dev, *buf, *mem, 0));
}

static void vk_init(VkCtx *v, uint32_t dev_index, uint32_t batch_size,
                    const Handshake *hs) {
    memset(v, 0, sizeof(*v));
    v->batch_size = batch_size;

    VkApplicationInfo app = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "wpavk",
        .apiVersion = VK_API_VERSION_1_2,
    };
    VkInstanceCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app,
    };
    VK_CHECK(vkCreateInstance(&ici, NULL, &v->instance));

    uint32_t dev_count = 0;
    VK_CHECK(vkEnumeratePhysicalDevices(v->instance, &dev_count, NULL));
    if (dev_count == 0) {
        fprintf(stderr, "error: no Vulkan physical devices found\n");
        exit(1);
    }
    if (dev_index >= dev_count) {
        fprintf(stderr, "error: device index %u out of range (0..%u)\n",
                dev_index, dev_count - 1);
        exit(1);
    }
    VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
    VK_CHECK(vkEnumeratePhysicalDevices(v->instance, &dev_count, devs));
    v->phys = devs[dev_index];
    free(devs);

    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(v->phys, &props);
    snprintf(v->dev_name, sizeof(v->dev_name), "%s", props.deviceName);

    uint32_t qf_count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(v->phys, &qf_count, NULL);
    VkQueueFamilyProperties *qfs = calloc(qf_count, sizeof(*qfs));
    vkGetPhysicalDeviceQueueFamilyProperties(v->phys, &qf_count, qfs);
    v->qf_idx = UINT32_MAX;
    for (uint32_t i = 0; i < qf_count; i++) {
        if (qfs[i].queueFlags & VK_QUEUE_COMPUTE_BIT) {
            v->qf_idx = i;
            break;
        }
    }
    free(qfs);
    if (v->qf_idx == UINT32_MAX) {
        fprintf(stderr, "error: no Vulkan compute queue family found\n");
        exit(1);
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = v->qf_idx,
        .queueCount = 1,
        .pQueuePriorities = &prio,
    };
    VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &qci,
    };
    VK_CHECK(vkCreateDevice(v->phys, &dci, NULL, &v->dev));
    vkGetDeviceQueue(v->dev, v->qf_idx, 0, &v->queue);

    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(v->phys, &mp);

    v->pw_bytes = (VkDeviceSize)batch_size * 16 * sizeof(uint32_t);
    v->out_bytes = (VkDeviceSize)batch_size * 8 * sizeof(uint32_t);
    create_buffer(v->dev, &mp, v->pw_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                  &v->pw_buf, &v->pw_mem);
    create_buffer(v->dev, &mp, v->out_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                  &v->out_buf, &v->out_mem);

    VK_CHECK(vkMapMemory(v->dev, v->pw_mem, 0, v->pw_bytes, 0,
                         (void **)&v->pw_ptr));
    VK_CHECK(vkMapMemory(v->dev, v->out_mem, 0, v->out_bytes, 0,
                         (void **)&v->out_ptr));

    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = pbkdf2_spv_len,
        .pCode = (const uint32_t *)pbkdf2_spv,
    };
    VK_CHECK(vkCreateShaderModule(v->dev, &smci, NULL, &v->sm));

    VkDescriptorSetLayoutBinding bindings[2] = {
        {.binding = 0,
         .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
         .descriptorCount = 1,
         .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT},
        {.binding = 1,
         .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
         .descriptorCount = 1,
         .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT},
    };
    VkDescriptorSetLayoutCreateInfo dslci = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 2,
        .pBindings = bindings,
    };
    VK_CHECK(vkCreateDescriptorSetLayout(v->dev, &dslci, NULL, &v->dsl));

    VkPushConstantRange pcr = {
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
        .offset = 0,
        .size = sizeof(struct PushParams),
    };
    VkPipelineLayoutCreateInfo plci = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1,
        .pSetLayouts = &v->dsl,
        .pushConstantRangeCount = 1,
        .pPushConstantRanges = &pcr,
    };
    VK_CHECK(vkCreatePipelineLayout(v->dev, &plci, NULL, &v->pl));

    VkComputePipelineCreateInfo cpci = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage =
            {
                .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                .stage = VK_SHADER_STAGE_COMPUTE_BIT,
                .module = v->sm,
                .pName = "main",
            },
        .layout = v->pl,
    };
    VK_CHECK(vkCreateComputePipelines(v->dev, VK_NULL_HANDLE, 1, &cpci, NULL,
                                      &v->pipe));

    VkDescriptorPoolSize pool_sz = {
        .type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 2,
    };
    VkDescriptorPoolCreateInfo dpci = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = 1,
        .poolSizeCount = 1,
        .pPoolSizes = &pool_sz,
    };
    VK_CHECK(vkCreateDescriptorPool(v->dev, &dpci, NULL, &v->pool));

    VkDescriptorSetAllocateInfo dsai = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = v->pool,
        .descriptorSetCount = 1,
        .pSetLayouts = &v->dsl,
    };
    VK_CHECK(vkAllocateDescriptorSets(v->dev, &dsai, &v->ds));

    VkDescriptorBufferInfo pw_info = {v->pw_buf, 0, v->pw_bytes};
    VkDescriptorBufferInfo out_info = {v->out_buf, 0, v->out_bytes};
    VkWriteDescriptorSet writes[2] = {
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
         .dstSet = v->ds,
         .dstBinding = 0,
         .descriptorCount = 1,
         .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
         .pBufferInfo = &pw_info},
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
         .dstSet = v->ds,
         .dstBinding = 1,
         .descriptorCount = 1,
         .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
         .pBufferInfo = &out_info},
    };
    vkUpdateDescriptorSets(v->dev, 2, writes, 0, NULL);

    VkCommandPoolCreateInfo cp_ci = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        .queueFamilyIndex = v->qf_idx,
    };
    VK_CHECK(vkCreateCommandPool(v->dev, &cp_ci, NULL, &v->cmd_pool));

    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = v->cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1,
    };
    VK_CHECK(vkAllocateCommandBuffers(v->dev, &cbai, &v->cmd));

    build_salt_block(hs->essid, hs->essid_len, 1u, v->params.s1);
    build_salt_block(hs->essid, hs->essid_len, 2u, v->params.s2);
}

static double vk_dispatch(VkCtx *v, uint32_t count) {
    v->params.num_cands = count;
    uint32_t total_threads = count * 2u;
    uint32_t groups = (total_threads + LOCAL_SIZE - 1u) / LOCAL_SIZE;

    double t0 = now_sec();
    VK_CHECK(vkResetCommandBuffer(v->cmd, 0));
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
    };
    VK_CHECK(vkBeginCommandBuffer(v->cmd, &cbbi));
    vkCmdBindPipeline(v->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, v->pipe);
    vkCmdBindDescriptorSets(v->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, v->pl, 0, 1,
                            &v->ds, 0, NULL);
    vkCmdPushConstants(v->cmd, v->pl, VK_SHADER_STAGE_COMPUTE_BIT, 0,
                       sizeof(v->params), &v->params);
    vkCmdDispatch(v->cmd, groups, 1, 1);
    VK_CHECK(vkEndCommandBuffer(v->cmd));

    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &v->cmd,
    };
    VK_CHECK(vkQueueSubmit(v->queue, 1, &si, VK_NULL_HANDLE));
    VK_CHECK(vkQueueWaitIdle(v->queue));
    return (now_sec() - t0) * 1000.0;
}

static void vk_destroy(VkCtx *v) {
    vkUnmapMemory(v->dev, v->out_mem);
    vkUnmapMemory(v->dev, v->pw_mem);
    vkDestroyCommandPool(v->dev, v->cmd_pool, NULL);
    vkDestroyDescriptorPool(v->dev, v->pool, NULL);
    vkDestroyPipeline(v->dev, v->pipe, NULL);
    vkDestroyPipelineLayout(v->dev, v->pl, NULL);
    vkDestroyDescriptorSetLayout(v->dev, v->dsl, NULL);
    vkDestroyShaderModule(v->dev, v->sm, NULL);
    vkDestroyBuffer(v->dev, v->out_buf, NULL);
    vkFreeMemory(v->dev, v->out_mem, NULL);
    vkDestroyBuffer(v->dev, v->pw_buf, NULL);
    vkFreeMemory(v->dev, v->pw_mem, NULL);
    vkDestroyDevice(v->dev, NULL);
    vkDestroyInstance(v->instance, NULL);
}

static char *read_first_line(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "error: cannot read %s: %s\n", path, strerror(errno));
        return NULL;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) != -1) {
        size_t s = 0;
        while (s < (size_t)n && isspace((unsigned char)line[s])) s++;
        if (s < (size_t)n && line[s] != '#') {
            trim_line(line);
            fclose(f);
            return line;
        }
    }
    free(line);
    fclose(f);
    fprintf(stderr, "error: no HC22000 hash line found in %s\n", path);
    return NULL;
}

static void write_outfile(const char *path, const char *hs_line,
                          const uint8_t *pw, size_t len) {
    FILE *f = fopen(path, "a");
    if (!f) {
        fprintf(stderr, "warning: cannot write outfile %s: %s\n", path,
                strerror(errno));
        return;
    }
    fprintf(f, "%s:", hs_line);
    int printable = 1;
    for (size_t i = 0; i < len; i++) {
        if (pw[i] < 0x20 || pw[i] >= 0x7f) printable = 0;
    }
    if (printable) {
        fwrite(pw, 1, len, f);
    } else {
        fprintf(f, "$HEX[");
        for (size_t i = 0; i < len; i++) fprintf(f, "%02x", pw[i]);
        fprintf(f, "]");
    }
    fprintf(f, "\n");
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 2) usage();

    const char *hs_path = NULL;
    const char *wl_path = NULL;
    const char *mask_arg = NULL;
    const char *session = "wpavk";
    const char *pot_arg = NULL;
    const char *outfile = NULL;
    const char *cli_cs[4] = {NULL, NULL, NULL, NULL};

    int do_bench = 0;
    int do_restore = 0;
    int do_status_auto = 0;
    int pot_disable = 0;
    int show_only = 0;
    int quiet = 0;
    double bench_secs = 10.0;
    double status_timer = 10.0;
    uint32_t batch_size = 4096;
    uint32_t dev_index = 0;
    __uint128_t skip = 0;
    __uint128_t limit = 0;
    int has_limit = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage();
        } else if (strcmp(a, "-w") == 0 || strcmp(a, "--wordlist") == 0) {
            if (++i >= argc) { fprintf(stderr, "error: --wordlist needs a path\n"); return 2; }
            wl_path = argv[i];
        } else if (strcmp(a, "-m") == 0 || strcmp(a, "--mask") == 0) {
            if (++i >= argc) { fprintf(stderr, "error: --mask needs a mask or .hcmask file\n"); return 2; }
            mask_arg = argv[i];
        } else if (strcmp(a, "-1") == 0 || strcmp(a, "--custom-charset1") == 0) {
            if (++i >= argc) return 2;
            cli_cs[0] = argv[i];
        } else if (strcmp(a, "-2") == 0 || strcmp(a, "--custom-charset2") == 0) {
            if (++i >= argc) return 2;
            cli_cs[1] = argv[i];
        } else if (strcmp(a, "-3") == 0 || strcmp(a, "--custom-charset3") == 0) {
            if (++i >= argc) return 2;
            cli_cs[2] = argv[i];
        } else if (strcmp(a, "-4") == 0 || strcmp(a, "--custom-charset4") == 0) {
            if (++i >= argc) return 2;
            cli_cs[3] = argv[i];
        } else if (strcmp(a, "--session") == 0) {
            if (++i >= argc) return 2;
            session = argv[i];
        } else if (strcmp(a, "--restore") == 0) {
            do_restore = 1;
        } else if (strcmp(a, "--status") == 0) {
            do_status_auto = 1;
        } else if (strcmp(a, "--status-timer") == 0) {
            if (++i >= argc) return 2;
            status_timer = strtod(argv[i], NULL);
            if (status_timer <= 0.0) status_timer = 10.0;
        } else if (strcmp(a, "--potfile-path") == 0) {
            if (++i >= argc) return 2;
            pot_arg = argv[i];
        } else if (strcmp(a, "--potfile-disable") == 0) {
            pot_disable = 1;
        } else if (strcmp(a, "--show") == 0) {
            show_only = 1;
        } else if (strcmp(a, "-o") == 0 || strcmp(a, "--outfile") == 0) {
            if (++i >= argc) return 2;
            outfile = argv[i];
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "--skip") == 0) {
            if (++i >= argc || parse_u128(argv[i], &skip) != 0) {
                fprintf(stderr, "error: --skip needs a non-negative integer\n");
                return 2;
            }
        } else if (strcmp(a, "-l") == 0 || strcmp(a, "--limit") == 0) {
            if (++i >= argc || parse_u128(argv[i], &limit) != 0) {
                fprintf(stderr, "error: --limit needs a non-negative integer\n");
                return 2;
            }
            has_limit = 1;
        } else if (strcmp(a, "--quiet") == 0) {
            quiet = 1;
        } else if (strcmp(a, "-b") == 0 || strcmp(a, "--benchmark") == 0) {
            do_bench = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                char *end = NULL;
                double v = strtod(argv[i + 1], &end);
                if (end != argv[i + 1] && *end == '\0' && v > 0.0) {
                    bench_secs = v;
                    i++;
                }
            }
        } else if (strcmp(a, "-B") == 0 || strcmp(a, "--batch") == 0) {
            if (++i >= argc) return 2;
            long v = strtol(argv[i], NULL, 10);
            if (v < 1 || v > 1048576) {
                fprintf(stderr, "error: --batch must be in 1..1048576\n");
                return 2;
            }
            batch_size = (uint32_t)v;
        } else if (strcmp(a, "-d") == 0 || strcmp(a, "--device") == 0) {
            if (++i >= argc) return 2;
            long v = strtol(argv[i], NULL, 10);
            if (v < 0) return 2;
            dev_index = (uint32_t)v;
        } else if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "error: unknown option %s\n", a);
            return 2;
        } else if (!hs_path) {
            hs_path = a;
        } else {
            fprintf(stderr, "error: unexpected argument %s\n", a);
            return 2;
        }
    }

    char restore_path[512];
    default_restore_path(session, restore_path, sizeof(restore_path));

    char pot_path[512];
    if (pot_arg) {
        snprintf(pot_path, sizeof(pot_path), "%s", pot_arg);
    } else {
        default_potfile_path(pot_path, sizeof(pot_path));
    }

    RestoreState rs;
    memset(&rs, 0, sizeof(rs));
    if (do_restore) {
        if (restore_load(restore_path, &rs) != 0) {
            fprintf(stderr, "error: cannot load restore file %s\n", restore_path);
            return 1;
        }
        hs_path = rs.hs_path;
        if (rs.batch_size > 0) batch_size = rs.batch_size;
        for (int i = 0; i < 4; i++) {
            if (rs.cs[i][0]) cli_cs[i] = rs.cs[i];
        }
        if (strcmp(rs.mode, "wordlist") == 0) {
            wl_path = rs.target;
        } else {
            mask_arg = rs.target;
        }
        if (!quiet) {
            printf("Restoring session '%s' from %s (tested: %llu)\n", session,
                   restore_path, (unsigned long long)rs.tested);
        }
    }

    if (!hs_path) usage();

    int modes = (wl_path != NULL) + (mask_arg != NULL) + do_bench;
    if (modes > 1) {
        fprintf(stderr, "error: choose only one of --wordlist, --mask, --benchmark\n");
        return 2;
    }
    if (modes == 0 && !show_only) do_bench = 1;

    char *hs_line = read_first_line(hs_path);
    if (!hs_line) return 1;

    Handshake hs;
    char err[256];
    if (handshake_parse(hs_line, &hs, err, sizeof(err)) != 0) {
        fprintf(stderr, "error: invalid HC22000 hash: %s\n", err);
        free(hs_line);
        return 1;
    }

    // Potfile check / --show
    if (!pot_disable && !do_bench) {
        char cached[256];
        if (potfile_lookup(pot_path, hs_line, cached, sizeof(cached))) {
            printf("%s:%s\n", hs_line, cached);
            if (show_only) {
                free(hs_line);
                handshake_free(&hs);
                return 0;
            }
            if (!quiet) {
                printf("INFO: Hash already present in potfile (%s). Use --potfile-disable to re-crack.\n",
                       pot_path);
            }
            free(hs_line);
            handshake_free(&hs);
            return 0;
        } else if (show_only) {
            free(hs_line);
            handshake_free(&hs);
            return 0;
        }
    } else if (show_only) {
        free(hs_line);
        handshake_free(&hs);
        return 0;
    }

    // Compile CLI custom charsets (?1..?4)
    Charset base_cs[4];
    int base_cs_set[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        if (cli_cs[i]) {
            if (charset_compile(cli_cs[i], &base_cs[i], err, sizeof(err)) != 0) {
                fprintf(stderr, "error: --custom-charset%d: %s\n", i + 1, err);
                free(hs_line);
                handshake_free(&hs);
                return 2;
            }
            base_cs_set[i] = 1;
        }
    }

    signal(SIGINT, on_sigint);
    TermState term;
    term_init(&term);

    VkCtx vk;
    vk_init(&vk, dev_index, batch_size, &hs);

    if (!quiet) {
        printf("wpavk (mode 22000) | %s | Batch:%u Local:%u\n", vk.dev_name,
               batch_size, LOCAL_SIZE);
        handshake_print(&hs);
        if (term.active) {
            printf("Controls: [s]tatus [p]ause [q]uit\n");
        }
        fflush(stdout);
    }

    time_t started_wall = time(NULL);
    double t_start = now_sec();
    double elapsed_prev = do_restore ? rs.elapsed_prev : 0.0;
    double last_status = t_start;
    double last_batch_ms = 0.0;

    uint64_t tested = do_restore ? rs.tested : 0;
    uint64_t run_tested = 0;
    int found = 0;
    int quit_key = 0;
    int paused = 0;
    uint8_t found_pw[64];
    size_t found_len = 0;

    StatusInfo si = {0};
    si.session = session;
    si.status = "Running";
    si.hs = &hs;
    si.started_wall = started_wall;
    si.batch_size = batch_size;

    char cand_first[72] = {0}, cand_last[72] = {0};
    char guess_buf[256] = {0};

    // Helper macro to handle interactive keys + auto-status
    #define HANDLE_KEYS_AND_STATUS() do {                                      \
        int _k;                                                                \
        while ((_k = term_poll_key(&term)) != 0) {                             \
            if (_k == 's' || _k == 'S' || _k == '\n' || _k == '\r') {          \
                si.elapsed_total = elapsed_prev + (now_sec() - t_start);       \
                si.tested = tested;                                            \
                si.last_batch_ms = last_batch_ms;                              \
                si.cand_first = cand_first;                                    \
                si.cand_last = cand_last;                                      \
                si.status = paused ? "Paused" : "Running";                     \
                print_status(&si);                                             \
                last_status = now_sec();                                       \
            } else if (_k == 'p' || _k == 'P') {                               \
                paused = !paused;                                              \
                printf("%s\n", paused ? "Paused (press p to resume, q to quit)" : "Resumed"); \
                fflush(stdout);                                                \
                while (paused && !g_stop && !quit_key) {                       \
                    usleep(100000);                                            \
                    int _pk = term_poll_key(&term);                            \
                    if (_pk == 'p' || _pk == 'P') { paused = 0; printf("Resumed\n"); fflush(stdout); } \
                    else if (_pk == 'q' || _pk == 'Q') { quit_key = 1; paused = 0; } \
                    else if (_pk == 's' || _pk == 'S') {                       \
                        si.elapsed_total = elapsed_prev + (now_sec() - t_start); \
                        si.tested = tested; si.status = "Paused";              \
                        print_status(&si);                                     \
                    }                                                          \
                }                                                              \
            } else if (_k == 'q' || _k == 'Q') {                               \
                quit_key = 1;                                                  \
            }                                                                  \
        }                                                                      \
        if (!quiet && do_status_auto && (now_sec() - last_status >= status_timer)) { \
            si.elapsed_total = elapsed_prev + (now_sec() - t_start);           \
            si.tested = tested;                                                \
            si.last_batch_ms = last_batch_ms;                                  \
            si.cand_first = cand_first;                                        \
            si.cand_last = cand_last;                                          \
            si.status = "Running";                                             \
            print_status(&si);                                                 \
            last_status = now_sec();                                           \
        }                                                                      \
    } while (0)

    if (wl_path) {
        int is_stdin = (strcmp(wl_path, "-") == 0);
        FILE *f = is_stdin ? stdin : fopen(wl_path, "r");
        if (!f) {
            fprintf(stderr, "error: cannot open wordlist %s: %s\n", wl_path,
                    strerror(errno));
            term_restore(&term);
            vk_destroy(&vk);
            free(hs_line);
            handshake_free(&hs);
            return 1;
        }
        si.guess_label = "Guess.Base";
        si.guess_value = is_stdin ? "stdin" : wl_path;
        si.guess_len = 0;
        si.queue_cur = 1;
        si.queue_total = 1;
        si.has_progress_total = 0;

        __uint128_t target_skip = do_restore ? rs.pos : skip;
        __uint128_t word_pos = 0;

        uint8_t (*cands)[64] = calloc(batch_size, 64);
        size_t *clens = calloc(batch_size, sizeof(size_t));
        uint32_t count = 0;
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;

        while (!g_stop && !quit_key && !found) {
            n = getline(&line, &cap, f);
            if (n >= 0) {
                while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
                if (n < 8 || n > 63) continue;
                if (word_pos < target_skip) {
                    word_pos++;
                    continue;
                }
                if (has_limit && (__uint128_t)(run_tested + count) >= limit) {
                    n = -1;
                    if (count == 0) break;
                } else {
                    memcpy(cands[count], line, (size_t)n);
                    clens[count] = (size_t)n;
                    pack_be_words(cands[count], clens[count],
                                  vk.pw_ptr + (size_t)count * 16);
                    count++;
                    word_pos++;
                    if (count < batch_size) continue;
                }
            } else if (count == 0) {
                break;
            }

            format_bytes_preview(cands[0], clens[0], cand_first, sizeof(cand_first));
            format_bytes_preview(cands[count - 1], clens[count - 1], cand_last, sizeof(cand_last));

            last_batch_ms = vk_dispatch(&vk, count);
            for (uint32_t i = 0; i < count; i++) {
                uint8_t pmk[32];
                unpack_be_pmk(vk.out_ptr + (size_t)i * 8, pmk);
                if (handshake_verify_pmk(&hs, pmk)) {
                    found = 1;
                    found_len = clens[i];
                    memcpy(found_pw, cands[i], found_len);
                    break;
                }
            }
            tested += count;
            run_tested += count;
            si.progress_cur = word_pos;
            count = 0;

            if (!is_stdin && !found) {
                snprintf(rs.mode, sizeof(rs.mode), "wordlist");
                snprintf(rs.hs_path, sizeof(rs.hs_path), "%s", hs_path);
                snprintf(rs.target, sizeof(rs.target), "%s", wl_path);
                rs.queue_idx = 0;
                rs.pos = word_pos;
                rs.tested = tested;
                rs.elapsed_prev = elapsed_prev + (now_sec() - t_start);
                rs.batch_size = batch_size;
                restore_save(restore_path, &rs);
            }

            HANDLE_KEYS_AND_STATUS();
            if (n < 0) break;
        }

        free(line);
        free(cands);
        free(clens);
        if (!is_stdin) fclose(f);
    } else if (mask_arg) {
        MaskQueue mq = {0};
        int is_hcmask = is_regular_file(mask_arg);
        if (is_hcmask) {
            if (mask_queue_load_file(&mq, mask_arg) != 0) {
                fprintf(stderr, "error: cannot load .hcmask file %s\n", mask_arg);
                term_restore(&term);
                vk_destroy(&vk);
                free(hs_line);
                handshake_free(&hs);
                return 1;
            }
        } else {
            mask_queue_push_raw(&mq, mask_arg);
        }

        uint8_t (*cands)[64] = calloc(batch_size, 64);
        size_t start_q = do_restore ? rs.queue_idx : 0;
        if (start_q >= mq.len) start_q = 0;

        for (size_t qi = start_q; qi < mq.len && !g_stop && !quit_key && !found; qi++) {
            MaskEntry *me = &mq.items[qi];
            Charset cs[4];
            int cs_set[4];
            for (int i = 0; i < 4; i++) {
                cs[i] = base_cs[i];
                cs_set[i] = base_cs_set[i];
                if (me->cs[i]) {
                    if (charset_compile(me->cs[i], &cs[i], err, sizeof(err)) != 0) {
                        fprintf(stderr, "error: .hcmask line %zu charset %d: %s\n",
                                qi + 1, i + 1, err);
                        found = -1;
                        break;
                    }
                    cs_set[i] = 1;
                }
            }
            if (found < 0) break;

            Mask m;
            if (mask_parse(me->mask, cs, cs_set, &m, err, sizeof(err)) != 0) {
                fprintf(stderr, "error: %s\n", err);
                found = -1;
                break;
            }

            snprintf(guess_buf, sizeof(guess_buf), "%s", me->mask);
            si.guess_label = "Guess.Mask";
            si.guess_value = guess_buf;
            si.guess_len = m.len;
            si.queue_cur = qi + 1;
            si.queue_total = mq.len;
            si.has_progress_total = 1;
            si.progress_total = m.total;
            si.progress_overflow = m.total_overflow;

            __uint128_t idx = (do_restore && qi == start_q) ? rs.pos : ((qi == 0) ? skip : 0);

            while (!g_stop && !quit_key && !found && (m.total_overflow || idx < m.total)) {
                uint32_t count = batch_size;
                if (!m.total_overflow && m.total - idx < count) {
                    count = (uint32_t)(m.total - idx);
                }
                if (has_limit && (__uint128_t)run_tested + count > limit) {
                    if ((__uint128_t)run_tested >= limit) break;
                    count = (uint32_t)(limit - run_tested);
                }

                for (uint32_t i = 0; i < count; i++) {
                    mask_materialize(&m, idx + i, cands[i]);
                    pack_be_words(cands[i], m.len, vk.pw_ptr + (size_t)i * 16);
                }
                format_bytes_preview(cands[0], m.len, cand_first, sizeof(cand_first));
                format_bytes_preview(cands[count - 1], m.len, cand_last, sizeof(cand_last));

                last_batch_ms = vk_dispatch(&vk, count);
                for (uint32_t i = 0; i < count; i++) {
                    uint8_t pmk[32];
                    unpack_be_pmk(vk.out_ptr + (size_t)i * 8, pmk);
                    if (handshake_verify_pmk(&hs, pmk)) {
                        found = 1;
                        found_len = m.len;
                        memcpy(found_pw, cands[i], found_len);
                        break;
                    }
                }
                tested += count;
                run_tested += count;
                idx += count;
                si.progress_cur = idx;

                if (!found) {
                    snprintf(rs.mode, sizeof(rs.mode), "%s", is_hcmask ? "hcmask" : "mask");
                    snprintf(rs.hs_path, sizeof(rs.hs_path), "%s", hs_path);
                    snprintf(rs.target, sizeof(rs.target), "%s", mask_arg);
                    for (int i = 0; i < 4; i++) {
                        snprintf(rs.cs[i], sizeof(rs.cs[i]), "%s", cli_cs[i] ? cli_cs[i] : "");
                    }
                    rs.queue_idx = qi;
                    rs.pos = idx;
                    rs.tested = tested;
                    rs.elapsed_prev = elapsed_prev + (now_sec() - t_start);
                    rs.batch_size = batch_size;
                    restore_save(restore_path, &rs);
                }

                HANDLE_KEYS_AND_STATUS();
            }
            if (has_limit && (__uint128_t)run_tested >= limit) break;
        }

        free(cands);
        mask_queue_free(&mq);
        if (found < 0) {
            term_restore(&term);
            vk_destroy(&vk);
            free(hs_line);
            handshake_free(&hs);
            return 2;
        }
    } else {
        // Benchmark mode
        double deadline = t_start + bench_secs;
        uint64_t counter = 0;
        si.guess_label = "Guess.Mask";
        si.guess_value = "benchmark (8-char base62)";
        si.guess_len = 8;
        si.has_progress_total = 0;

        while (!g_stop && !quit_key && now_sec() < deadline) {
            uint8_t first[8], last[8];
            for (uint32_t i = 0; i < batch_size; i++) {
                uint8_t pw[8];
                bench_word(counter++, pw);
                if (i == 0) memcpy(first, pw, 8);
                if (i + 1 == batch_size) memcpy(last, pw, 8);
                pack_be_words(pw, 8, vk.pw_ptr + (size_t)i * 16);
            }
            format_bytes_preview(first, 8, cand_first, sizeof(cand_first));
            format_bytes_preview(last, 8, cand_last, sizeof(cand_last));
            last_batch_ms = vk_dispatch(&vk, batch_size);
            for (uint32_t i = 0; i < batch_size; i++) {
                uint8_t pmk[32];
                unpack_be_pmk(vk.out_ptr + (size_t)i * 8, pmk);
                (void)handshake_verify_pmk(&hs, pmk);
            }
            tested += batch_size;
            HANDLE_KEYS_AND_STATUS();
        }
    }

    term_restore(&term);

    double elapsed_total = elapsed_prev + (now_sec() - t_start);
    si.elapsed_total = elapsed_total;
    si.tested = tested;
    si.last_batch_ms = last_batch_ms;
    si.cand_first = cand_first;
    si.cand_last = cand_last;

    if (found) {
        if (!pot_disable) potfile_append(pot_path, hs_line, found_pw, found_len);
        if (outfile) write_outfile(outfile, hs_line, found_pw, found_len);
        remove(restore_path); // session completed

        if (quiet) {
            printf("%s:", hs_line);
            fwrite(found_pw, 1, found_len, stdout);
            printf("\n");
        } else {
            printf("\n%s:", hs_line);
            int printable = 1;
            for (size_t i = 0; i < found_len; i++) {
                if (found_pw[i] < 0x20 || found_pw[i] >= 0x7f) printable = 0;
            }
            if (printable) {
                fwrite(found_pw, 1, found_len, stdout);
            } else {
                printf("$HEX[");
                for (size_t i = 0; i < found_len; i++) printf("%02x", found_pw[i]);
                printf("]");
            }
            printf("\n");
            si.status = "Cracked";
            print_status(&si);
        }
    } else if (do_bench) {
        si.status = (g_stop || quit_key) ? "Aborted" : "Benchmark complete";
        if (!quiet) print_status(&si);
    } else if (g_stop || quit_key) {
        si.status = "Quit (session saved)";
        if (!quiet) {
            print_status(&si);
            printf("Resume with: wpavk --restore --session %s\n", session);
        }
    } else {
        remove(restore_path);
        si.status = "Exhausted";
        if (!quiet) print_status(&si);
    }

    vk_destroy(&vk);
    free(hs_line);
    handshake_free(&hs);
    return 0;
}
