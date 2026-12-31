// wpavk - Vulkan GPU WPA2-PSK cracker (tuned for Intel HD 4000 / hasvk).
// Supports HC22000 (EAPOL + PMKID), wordlists (or stdin), masks, and benchmark.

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
            "wpavk - fast Vulkan GPU WPA2-PSK cracker (PBKDF2-HMAC-SHA1)\n"
            "\n"
            "USAGE:\n"
            "    wpavk <handshake.hc22000> [ATTACK] [OPTIONS]\n"
            "\n"
            "ATTACK (choose one; default: --benchmark 10):\n"
            "    -w, --wordlist <FILE>     Dictionary attack (use - for stdin)\n"
            "    -m, --mask <MASK>         Mask attack (?l ?u ?d ?s ?a ?b ?\?)\n"
            "    -b, --benchmark [SECS]    Benchmark generated 8-char candidates\n"
            "\n"
            "OPTIONS:\n"
            "    -B, --batch <N>           Candidates per GPU dispatch (default: 4096)\n"
            "    -d, --device <N>          Vulkan physical device index (default: 0)\n"
            "    -h, --help                Show this help\n"
            "\n"
            "EXAMPLES:\n"
            "    wpavk handshake.hc22000 --benchmark 10\n"
            "    wpavk handshake.hc22000 -w rockyou.txt\n"
            "    wpavk handshake.hc22000 -m 'air@?d?d?d?d'\n");
    exit(2);
}

// ---------------------------------------------------------------------------
// Mask support (?l ?u ?d ?s ?a ?b ??)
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

static int mask_parse(const char *s, Mask *m, char *err, size_t err_sz) {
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
            switch (s[i]) {
            case 'l':
                memcpy(cs->chars, "abcdefghijklmnopqrstuvwxyz", 26);
                cs->len = 26;
                break;
            case 'u':
                memcpy(cs->chars, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 26);
                cs->len = 26;
                break;
            case 'd':
                memcpy(cs->chars, "0123456789", 10);
                cs->len = 10;
                break;
            case 's': {
                const char *sym = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
                size_t n = strlen(sym);
                memcpy(cs->chars, sym, n);
                cs->len = n;
                break;
            }
            case 'a': {
                size_t n = 0;
                for (int c = 0x20; c < 0x7f; c++) cs->chars[n++] = (uint8_t)c;
                cs->len = n;
                break;
            }
            case 'b':
                for (int c = 0; c < 256; c++) cs->chars[c] = (uint8_t)c;
                cs->len = 256;
                break;
            case '?':
                cs->chars[0] = '?';
                cs->len = 1;
                break;
            default:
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

static void print_u128(__uint128_t v, char *buf, size_t buf_sz) {
    if (v == 0) {
        snprintf(buf, buf_sz, "0");
        return;
    }
    char tmp[64];
    int n = 0;
    while (v > 0 && n < 63) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    size_t pos = 0;
    while (n > 0 && pos + 1 < buf_sz) {
        buf[pos++] = tmp[--n];
    }
    buf[pos] = '\0';
}

static void pack_be_words(const uint8_t *bytes, size_t len, uint32_t out[16]) {
    memset(out, 0, 16 * sizeof(uint32_t));
    if (len > 64) len = 64;
    for (size_t i = 0; i < len; i++) {
        out[i >> 2] |= (uint32_t)bytes[i] << ((3u - (i & 3u)) * 8u);
    }
}

static void unpack_be_pmk(const uint32_t w[8], uint8_t out[32]) {
    for (int i = 0; i < 8; i++) {
        store_be32(out + i * 4, w[i]);
    }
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
    for (int j = 0; j < 16; j++) {
        out[j] = load_be32(bytes + j * 4);
    }
}

static void print_password(const uint8_t *pw, size_t len) {
    int printable = 1;
    for (size_t i = 0; i < len; i++) {
        if (pw[i] < 0x20 || pw[i] >= 0x7f) {
            printable = 0;
            break;
        }
    }
    printf("FOUND: ");
    if (printable) {
        fwrite(pw, 1, len, stdout);
    } else {
        printf("hex:");
        for (size_t i = 0; i < len; i++) printf("%02x", pw[i]);
    }
    printf("\nPassword (hex): ");
    for (size_t i = 0; i < len; i++) printf("%02x", pw[i]);
    printf("\n");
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
    printf("Device: %s (Vulkan %u.%u.%u) | batch: %u | local_size: %u\n",
           props.deviceName, VK_API_VERSION_MAJOR(props.apiVersion),
           VK_API_VERSION_MINOR(props.apiVersion),
           VK_API_VERSION_PATCH(props.apiVersion), batch_size, LOCAL_SIZE);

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

    // Persistently map both host-coherent buffers (zero map/unmap per batch).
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

static void vk_dispatch(VkCtx *v, uint32_t count) {
    v->params.num_cands = count;
    uint32_t total_threads = count * 2u;
    uint32_t groups = (total_threads + LOCAL_SIZE - 1u) / LOCAL_SIZE;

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
        // skip empty/comment lines
        size_t s = 0;
        while (s < (size_t)n && isspace((unsigned char)line[s])) s++;
        if (s < (size_t)n && line[s] != '#') {
            fclose(f);
            return line;
        }
    }
    free(line);
    fclose(f);
    fprintf(stderr, "error: no HC22000 hash line found in %s\n", path);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) usage();

    const char *hs_path = NULL;
    const char *wl_path = NULL;
    const char *mask_str = NULL;
    int do_bench = 0;
    double bench_secs = 10.0;
    uint32_t batch_size = 4096;
    uint32_t dev_index = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage();
        } else if (strcmp(a, "-w") == 0 || strcmp(a, "--wordlist") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "error: --wordlist needs a path\n");
                return 2;
            }
            wl_path = argv[i];
        } else if (strcmp(a, "-m") == 0 || strcmp(a, "--mask") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "error: --mask needs a mask string\n");
                return 2;
            }
            mask_str = argv[i];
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
            if (++i >= argc) {
                fprintf(stderr, "error: --batch needs a positive integer\n");
                return 2;
            }
            long v = strtol(argv[i], NULL, 10);
            if (v < 1 || v > 1048576) {
                fprintf(stderr, "error: --batch must be in 1..1048576\n");
                return 2;
            }
            batch_size = (uint32_t)v;
        } else if (strcmp(a, "-d") == 0 || strcmp(a, "--device") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "error: --device needs a non-negative integer\n");
                return 2;
            }
            long v = strtol(argv[i], NULL, 10);
            if (v < 0) {
                fprintf(stderr, "error: --device must be >= 0\n");
                return 2;
            }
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

    int modes = (wl_path != NULL) + (mask_str != NULL) + do_bench;
    if (modes > 1) {
        fprintf(stderr,
                "error: choose only one of --wordlist, --mask, --benchmark\n");
        return 2;
    }
    if (modes == 0) do_bench = 1;
    if (!hs_path) usage();

    char *hs_line = read_first_line(hs_path);
    if (!hs_line) return 1;

    Handshake hs;
    char err[256];
    if (handshake_parse(hs_line, &hs, err, sizeof(err)) != 0) {
        fprintf(stderr, "error: invalid HC22000 hash: %s\n", err);
        free(hs_line);
        return 1;
    }
    free(hs_line);
    handshake_print(&hs);

    signal(SIGINT, on_sigint);

    VkCtx vk;
    vk_init(&vk, dev_index, batch_size, &hs);

    uint64_t tested = 0;
    int found = 0;
    uint8_t found_pw[64];
    size_t found_len = 0;
    double t_start = now_sec();
    double last_status = t_start;

    if (wl_path) {
        FILE *f = (strcmp(wl_path, "-") == 0) ? stdin : fopen(wl_path, "r");
        if (!f) {
            fprintf(stderr, "error: cannot open wordlist %s: %s\n", wl_path,
                    strerror(errno));
            vk_destroy(&vk);
            handshake_free(&hs);
            return 1;
        }
        printf("Wordlist: %s\n", wl_path);

        uint8_t (*cands)[64] = calloc(batch_size, 64);
        size_t *clens = calloc(batch_size, sizeof(size_t));
        uint32_t count = 0;
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;

        while (!g_stop && !found) {
            n = getline(&line, &cap, f);
            if (n >= 0) {
                while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
                    n--;
                }
                if (n < 8 || n > 63) continue;
                memcpy(cands[count], line, (size_t)n);
                clens[count] = (size_t)n;
                pack_be_words(cands[count], clens[count],
                              vk.pw_ptr + (size_t)count * 16);
                count++;
                if (count < batch_size) continue;
            } else if (count == 0) {
                break;
            }

            vk_dispatch(&vk, count);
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
            count = 0;

            double now = now_sec();
            if (!found && now - last_status >= 1.0) {
                double el = now - t_start;
                fprintf(stderr, "[status] %6.1fs | %llu cands | %.1f H/s\n", el,
                        (unsigned long long)tested, (double)tested / el);
                last_status = now;
            }
            if (n < 0) break;
        }

        free(line);
        free(cands);
        free(clens);
        if (f != stdin) fclose(f);
    } else if (mask_str) {
        Mask m;
        if (mask_parse(mask_str, &m, err, sizeof(err)) != 0) {
            fprintf(stderr, "error: %s\n", err);
            vk_destroy(&vk);
            handshake_free(&hs);
            return 2;
        }
        char tot_buf[64];
        if (m.total_overflow) {
            snprintf(tot_buf, sizeof(tot_buf), ">2^128");
        } else {
            print_u128(m.total, tot_buf, sizeof(tot_buf));
        }
        printf("Mask: %s | keyspace: %s | length: %zu\n", mask_str, tot_buf,
               m.len);

        uint8_t (*cands)[64] = calloc(batch_size, 64);
        __uint128_t idx = 0;
        while (!g_stop && !found && (m.total_overflow || idx < m.total)) {
            uint32_t count = batch_size;
            if (!m.total_overflow && m.total - idx < count) {
                count = (uint32_t)(m.total - idx);
            }
            for (uint32_t i = 0; i < count; i++) {
                mask_materialize(&m, idx + i, cands[i]);
                pack_be_words(cands[i], m.len, vk.pw_ptr + (size_t)i * 16);
            }
            vk_dispatch(&vk, count);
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
            idx += count;

            double now = now_sec();
            if (!found && now - last_status >= 1.0) {
                double el = now - t_start;
                if (!m.total_overflow && m.total > 0) {
                    double pct =
                        ((double)idx / (double)m.total) * 100.0;
                    fprintf(stderr,
                            "[status] %6.1fs | %llu cands (%5.1f%%) | %.1f H/s\n",
                            el, (unsigned long long)tested, pct,
                            (double)tested / el);
                } else {
                    fprintf(stderr,
                            "[status] %6.1fs | %llu cands | %.1f H/s\n", el,
                            (unsigned long long)tested, (double)tested / el);
                }
                last_status = now;
            }
        }
        free(cands);
    } else {
        printf("Benchmark: generated 8-char candidates for %.2fs\n",
               bench_secs);
        double deadline = t_start + bench_secs;
        uint64_t counter = 0;
        while (!g_stop && now_sec() < deadline) {
            for (uint32_t i = 0; i < batch_size; i++) {
                uint8_t pw[8];
                bench_word(counter++, pw);
                pack_be_words(pw, 8, vk.pw_ptr + (size_t)i * 16);
            }
            vk_dispatch(&vk, batch_size);
            for (uint32_t i = 0; i < batch_size; i++) {
                uint8_t pmk[32];
                unpack_be_pmk(vk.out_ptr + (size_t)i * 8, pmk);
                (void)handshake_verify_pmk(&hs, pmk);
            }
            tested += batch_size;
            double now = now_sec();
            if (now - last_status >= 1.0) {
                double el = now - t_start;
                fprintf(stderr, "[status] %6.1fs | %llu cands | %.1f H/s\n", el,
                        (unsigned long long)tested, (double)tested / el);
                last_status = now;
            }
        }
    }

    double elapsed = now_sec() - t_start;
    double rate = (elapsed > 1e-9) ? (double)tested / elapsed : 0.0;
    printf("\nElapsed: %.3f s | Tested: %llu | Speed: %.2f H/s (%.2f kH/s)\n",
           elapsed, (unsigned long long)tested, rate, rate / 1000.0);
    if (found) {
        print_password(found_pw, found_len);
    } else if (do_bench) {
        printf("Benchmark complete.\n");
    } else if (g_stop) {
        printf("Stopped.\n");
    } else {
        printf("Not found.\n");
    }

    vk_destroy(&vk);
    handshake_free(&hs);
    return 0;
}
