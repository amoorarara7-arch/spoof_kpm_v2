#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.9.6");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("user");
KPM_DESCRIPTION("System and hardware spoofer");

/*
 * Default 1: mengikuti semantik standar copy_to_user() Linux (0 = sukses, >0 = sisa byte gagal).
 * Jalankan `probe-copy` via CTL0 untuk memverifikasi di perangkat Anda:
 * - probe-copy ret=0 -> biarkan 1
 * - probe-copy ret=4 -> ubah ke 0
 */
#define KPM_COPY_RETURNS_UNCOPIED 1

/*
 * Jika SDK KPM Anda menyediakan current_tgid() / task_tgid_vnr(), ganti makro ini
 * agar tracking FD terisolasi per-proses (tgid), bukan per-UID.
 */
#define TRACK_OWNER_ID() ((int)current_uid())

#define READ_ONCE_INT(x)      (*(const volatile int *)&(x))
#define WRITE_ONCE_INT(x, v)  (*(volatile int *)&(x) = (v))

#ifdef __NR_newfstatat
#define KPM_NR_FSTATAT __NR_newfstatat
#elif defined(__NR3264_fstatat)
#define KPM_NR_FSTATAT __NR3264_fstatat
#endif

#ifdef __NR_pread64
#define KPM_NR_PREAD __NR_pread64
#elif defined(__NR_pread)
#define KPM_NR_PREAD __NR_pread
#endif

// ==========================================
// ATOMIC INLINE ARM64 (BEBAS SIMBOL LIBGCC)
// ==========================================
static inline int a32_load_acq(const volatile int *p)
{
    int v;
    asm volatile("ldar %w0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static inline void a32_store_rel(volatile int *p, int v)
{
    asm volatile("stlr %w1, [%0]" : : "r"(p), "r"(v) : "memory");
}

static inline void *aptr_load_acq(void * const volatile *p)
{
    void *v;
    asm volatile("ldar %0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static inline void aptr_store_rel(void * volatile *p, void *v)
{
    asm volatile("stlr %1, [%0]" : : "r"(p), "r"(v) : "memory");
}

static inline int a32_cas_acq(volatile int *p, int expected, int desired)
{
    int old, tmp;
    asm volatile(
        "1: ldaxr %w0, [%2]\n"
        "   cmp   %w0, %w3\n"
        "   b.ne  2f\n"
        "   stxr  %w1, %w4, [%2]\n"
        "   cbnz  %w1, 1b\n"
        "   mov   %w1, #1\n"
        "   b     3f\n"
        "2: clrex\n"
        "   mov   %w1, #0\n"
        "3:\n"
        : "=&r"(old), "=&r"(tmp)
        : "r"(p), "r"(expected), "r"(desired)
        : "cc", "memory");
    return tmp;
}

static inline int a32_fetch_add(volatile int *p, int delta)
{
    int old, nval, tmp;
    asm volatile(
        "1: ldaxr %w0, [%3]\n"
        "   add   %w1, %w0, %w4\n"
        "   stlxr %w2, %w1, [%3]\n"
        "   cbnz  %w2, 1b\n"
        : "=&r"(old), "=&r"(nval), "=&r"(tmp)
        : "r"(p), "r"(delta)
        : "memory");
    return old;
}

// ==========================================
// HELPER MANDIRI
// ==========================================
static void my_memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    size_t i;
    for (i = 0; i < n; i++) {
        d[i] = s[i];
        asm volatile("" ::: "memory");
    }
}

static size_t my_strlen(const char *s)
{
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static long my_find(const char *haystack, const char *needle)
{
    const char *p = haystack;
    if (!haystack || !needle || !*needle) return -1;
    while (*p) {
        const char *h = p;
        const char *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return (long)(p - haystack);
        p++;
    }
    return -1;
}

static int my_strstr(const char *haystack, const char *needle)
{
    return my_find(haystack, needle) >= 0;
}

static int my_streq(const char *a, const char *b)
{
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static int my_strncmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i] || !b[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
    }
    return 0;
}

static int my_strend(const char *s, const char *suf)
{
    size_t slen = my_strlen(s);
    size_t ulen = my_strlen(suf);
    if (slen < ulen) return 0;
    return my_streq(s + (slen - ulen), suf);
}

static void my_strlcpy(char *dst, const char *src, size_t size)
{
    size_t i = 0;
    if (size == 0) return;
    while (i + 1 < size && src[i]) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

static void my_strlcat(char *dst, const char *src, size_t size)
{
    size_t dlen = my_strlen(dst);
    if (dlen >= size) return;
    my_strlcpy(dst + dlen, src, size - dlen);
}

static long safe_copy_to_user_bytes(void __user *dst, const void *src, size_t count)
{
    long r = compat_copy_to_user(dst, src, count);
#if KPM_COPY_RETURNS_UNCOPIED
    if (r < 0) return -1;
    if ((size_t)r >= count) return 0;
    return (long)(count - (size_t)r);
#else
    return r;
#endif
}

// Fallback baca binary dari userspace jika compat_copy_from_user tidak tersedia di <kputils.h>
static long my_copy_from_user_bin(void *dst, const void __user *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const char __user *s = (const char __user *)src;
    size_t i;
    for (i = 0; i < n; i++) {
        char tmp = 0;
        long r = compat_strncpy_from_user(&tmp, s + i, 1);
        if (r < 0) return r;
        d[i] = (r == 0) ? 0 : (unsigned char)tmp;
    }
    return (long)n;
}

// Normalisasi path: lipat "//", "/./", dan selesaikan "/../"
static void normalize_path(char *p)
{
    size_t r = 0, w = 0;
    int abs_path;
    if (!p || !p[0]) return;

    abs_path = (p[0] == '/');
    if (abs_path) {
        p[w++] = '/';
        r++;
    }
    while (p[r]) {
        while (p[r] == '/') r++;
        if (!p[r]) break;
        if (p[r] == '.' && (p[r + 1] == '/' || p[r + 1] == '\0')) {
            r++;
            continue;
        }
        if (p[r] == '.' && p[r + 1] == '.' && (p[r + 2] == '/' || p[r + 2] == '\0')) {
            r += 2;
            if (abs_path) {
                if (w > 1) {
                    w--;
                    while (w > 1 && p[w - 1] != '/') w--;
                }
            } else {
                if (w > 0 && !(w >= 2 && p[w - 1] == '.' && p[w - 2] == '.' && (w == 2 || p[w - 3] == '/'))) {
                    if (w > 0 && p[w - 1] == '/') w--;
                    while (w > 0 && p[w - 1] != '/') w--;
                } else {
                    if (w > 0 && p[w - 1] != '/') p[w++] = '/';
                    p[w++] = '.'; p[w++] = '.'; p[w++] = '/';
                }
            }
            continue;
        }
        if (w > 0 && p[w - 1] != '/') p[w++] = '/';
        while (p[r] && p[r] != '/') {
            p[w++] = p[r++];
        }
    }
    if (w > 1 && p[w - 1] == '/') w--;
    if (w == 0 && abs_path) p[w++] = '/';
    p[w] = '\0';
}

static int path_prefix_match(const char *p, const char *prefix)
{
    size_t len = my_strlen(prefix);
    if (len == 0) return 0;
    if (my_strncmp(p, prefix, len) != 0) return 0;
    return (p[len] == '\0' || p[len] == '/');
}

static int my_streq_dir(const char *p, const char *dir)
{
    size_t plen = my_strlen(p);
    size_t dlen = my_strlen(dir);
    if (plen > 0 && p[plen - 1] == '/') plen--;
    if (plen != dlen) return 0;
    return my_strncmp(p, dir, dlen) == 0;
}

static int is_system_path(const char *p)
{
    if (p[0] != '/') return 0;
    if (my_strncmp(p, "/system/", 8) == 0)      return 1;
    if (my_strncmp(p, "/system_ext/", 12) == 0) return 1;
    if (my_strncmp(p, "/vendor/", 8) == 0)      return 1;
    if (my_strncmp(p, "/product/", 9) == 0)     return 1;
    if (my_strncmp(p, "/odm/", 5) == 0)         return 1;
    if (my_strncmp(p, "/oem/", 5) == 0)         return 1;
    return 0;
}

static int is_uid_app(void)
{
    unsigned int uid = (unsigned int)current_uid();
    return (uid % 100000U) >= 10000U;
}

// ==========================================
// PROFIL DINAMIS & 4-SLOT REFCOUNTED BUFFER
// ==========================================
struct my_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct spoof_profile {
    char brand[64];
    char model[64];
    char device[64];
    char android_ver[16];
    char fingerprint[256];
    char krelease[65];
    char soc_serial[32];
    char soc_machine[32];
    char soc_id[16];
};

#define BUF_SLOTS 4

struct spoof_buffers {
    volatile int readers;
    char   build_prop[1024];
    size_t build_prop_len;
    char   proc_version[256];
    size_t proc_version_len;
    char   soc_serial[36];
    size_t soc_serial_len;
    char   soc_machine[36];
    size_t soc_machine_len;
    char   soc_id[20];
    size_t soc_id_len;
    char   cpuinfo[2560];
    size_t cpuinfo_len;
    char   krelease[65];
};

static int  g_enabled             = 1;
static int  g_block_vendor_camera = 1;
static long g_uptime_offset_sec   = 0;

static volatile int g_profile_lock = 0;
static struct spoof_profile g_prof = {
    .brand       = "Xiaomi",
    .model       = "Redmi Note 7",
    .device      = "lavender",
    .android_ver = "10",
    .fingerprint = "xiaomi/lavender/lavender:10/QKQ1.190910.002/V12.5.1.0.QFGMIXM:user/release-keys",
    .krelease    = "4.4.205-perf-g7a8b9c0",
    .soc_serial  = "29481057",
    .soc_machine = "SDM660",
    .soc_id      = "317"
};

static struct spoof_buffers g_bufs[BUF_SLOTS];
static void * volatile g_active_buf = NULL;

static struct spoof_buffers *acquire_active_buf(void)
{
    for (;;) {
        struct spoof_buffers *b = (struct spoof_buffers *)aptr_load_acq(&g_active_buf);
        if (!b) return NULL;
        a32_fetch_add(&b->readers, 1);
        if ((struct spoof_buffers *)aptr_load_acq(&g_active_buf) == b) {
            return b;
        }
        a32_fetch_add(&b->readers, -1);
    }
}

static void release_active_buf(struct spoof_buffers *b)
{
    if (b) a32_fetch_add(&b->readers, -1);
}

// ==========================================
// TRACKING TABLE (PER-SLOT ATOMIC STATE)
// ==========================================
#define TRACK_CAP 512
#define SLOT_EMPTY 0
#define SLOT_BUSY  1
#define SLOT_READY 2

struct track_ent {
    volatile int state;
    int    owner;
    int    fd;
    int    kind;
    size_t offset;
};

static struct track_ent g_track[TRACK_CAP];
static volatile int g_track_evict = 0;

static int track_try_update_existing(int owner, int fd, int kind)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) {
                    g_track[i].kind = kind;
                    g_track[i].offset = 0;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) return 1;
            }
        }
    }
    return 0;
}

static void track_add(int owner, int fd, int kind)
{
    int i, retries;
    for (retries = 0; retries < 3; retries++) {
        if (track_try_update_existing(owner, fd, kind)) return;

        for (i = 0; i < TRACK_CAP; i++) {
            if (a32_cas_acq(&g_track[i].state, SLOT_EMPTY, SLOT_BUSY)) {
                if (track_try_update_existing(owner, fd, kind)) {
                    a32_store_rel(&g_track[i].state, SLOT_EMPTY);
                    return;
                }
                g_track[i].owner  = owner;
                g_track[i].fd     = fd;
                g_track[i].kind   = kind;
                g_track[i].offset = 0;
                a32_store_rel(&g_track[i].state, SLOT_READY);
                return;
            }
        }

        // Evict satu slot jika penuh
        {
            int idx = a32_fetch_add(&g_track_evict, 1) & (TRACK_CAP - 1);
            if (a32_cas_acq(&g_track[idx].state, SLOT_READY, SLOT_BUSY)) {
                if (track_try_update_existing(owner, fd, kind)) {
                    a32_store_rel(&g_track[idx].state, SLOT_READY);
                    return;
                }
                g_track[idx].owner  = owner;
                g_track[idx].fd     = fd;
                g_track[idx].kind   = kind;
                g_track[idx].offset = 0;
                a32_store_rel(&g_track[idx].state, SLOT_READY);
                return;
            }
        }
    }
}

static int track_get(int owner, int fd, int *kind_out, size_t *offset_out)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) {
                    if (kind_out)   *kind_out   = g_track[i].kind;
                    if (offset_out) *offset_out = g_track[i].offset;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) return 1;
            }
        }
    }
    return 0;
}

static void track_set_offset(int owner, int fd, size_t new_off)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) g_track[i].offset = new_off;
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) return;
            }
        }
    }
}

static void track_dup(int owner, int oldfd, int newfd)
{
    int kind = 0;
    if (oldfd == newfd) return;
    if (track_get(owner, oldfd, &kind, NULL) && kind > 0) {
        track_add(owner, newfd, kind);
    }
}

static void track_remove(int owner, int fd)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                if (g_track[i].owner == owner && g_track[i].fd == fd) {
                    a32_store_rel(&g_track[i].state, SLOT_EMPTY);
                    return;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
            }
        }
    }
}

// ==========================================
// BUFFER REBUILD & RANDOM UPTIME
// ==========================================
static void generate_uptime_offset(void)
{
    int dummy = 0;
    unsigned long seed = (unsigned long)&dummy;
    seed ^= (unsigned long)current_uid();
    seed = seed * 1103515245UL + 12345UL;
    g_uptime_offset_sec = 604800L + (long)(seed % 604800UL);
}

static struct spoof_buffers *pick_free_buf_slot(void)
{
    int i;
    struct spoof_buffers *cur = (struct spoof_buffers *)aptr_load_acq(&g_active_buf);
    for (i = 0; i < BUF_SLOTS; i++) {
        if (&g_bufs[i] != cur && a32_load_acq(&g_bufs[i].readers) == 0) {
            return &g_bufs[i];
        }
    }
    return NULL;
}

static int rebuild_spoof_buffers_locked(const struct spoof_profile *p)
{
    struct spoof_buffers *b = pick_free_buf_slot();
    int core;
    if (!b) return -2; /* no free slot */

    b->build_prop[0] = '\0';
    my_strlcat(b->build_prop, "ro.product.brand=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->brand, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.model=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->model, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.device=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.release=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->android_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.fingerprint=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->fingerprint, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.flavor=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "-user\nro.build.tags=release-keys\nro.build.type=user\nro.build.user=android-build\n", sizeof(b->build_prop));
    b->build_prop_len = my_strlen(b->build_prop);

    b->proc_version[0] = '\0';
    my_strlcat(b->proc_version, "Linux version ", sizeof(b->proc_version));
    my_strlcat(b->proc_version, p->krelease, sizeof(b->proc_version));
    my_strlcat(b->proc_version, " (builder@android) (clang version 10.0.7) #1 SMP PREEMPT\n", sizeof(b->proc_version));
    b->proc_version_len = my_strlen(b->proc_version);

    b->soc_serial[0] = '\0';
    my_strlcat(b->soc_serial, p->soc_serial, sizeof(b->soc_serial));
    my_strlcat(b->soc_serial, "\n", sizeof(b->soc_serial));
    b->soc_serial_len = my_strlen(b->soc_serial);

    b->soc_machine[0] = '\0';
    my_strlcat(b->soc_machine, p->soc_machine, sizeof(b->soc_machine));
    my_strlcat(b->soc_machine, "\n", sizeof(b->soc_machine));
    b->soc_machine_len = my_strlen(b->soc_machine);

    b->soc_id[0] = '\0';
    my_strlcat(b->soc_id, p->soc_id, sizeof(b->soc_id));
    my_strlcat(b->soc_id, "\n", sizeof(b->soc_id));
    b->soc_id_len = my_strlen(b->soc_id);

    b->cpuinfo[0] = '\0';
    for (core = 0; core < 8; core++) {
        char num[2];
        num[0] = (char)('0' + core);
        num[1] = '\0';
        my_strlcat(b->cpuinfo, "processor\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, num, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nBogoMIPS\t: 38.40\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU implementer\t: 0x51\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU architecture: 8\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU variant\t: 0xa\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, core < 4 ? "CPU part\t: 0x801\n" : "CPU part\t: 0x800\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU revision\t: 2\n\n", sizeof(b->cpuinfo));
    }
    my_strlcat(b->cpuinfo, "Hardware\t: Qualcomm Technologies, Inc ", sizeof(b->cpuinfo));
    my_strlcat(b->cpuinfo, p->soc_machine, sizeof(b->cpuinfo));
    my_strlcat(b->cpuinfo, "\n", sizeof(b->cpuinfo));
    b->cpuinfo_len = my_strlen(b->cpuinfo);

    my_strlcpy(b->krelease, p->krelease, sizeof(b->krelease));

    aptr_store_rel(&g_active_buf, b);
    return 0;
}

__attribute__((used)) static void reply_user(char *__user out_msg, int outlen, const char *msg)
{
    size_t len;
    if (!out_msg || outlen <= 0 || !msg) return;
    len = my_strlen(msg) + 1;
    if (len > (size_t)outlen) len = (size_t)outlen;
    compat_copy_to_user(out_msg, msg, len);
}

__attribute__((used)) static int parse_and_set_profile(const char *arg_str)
{
    struct spoof_profile tmp;
    const char *p = arg_str;
    int idx, ret;

    while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
    my_memcpy(&tmp, &g_prof, sizeof(tmp));
    a32_store_rel(&g_profile_lock, 0);

    for (idx = 0; idx < 9; idx++) {
        char *dst; size_t cap; size_t j = 0;
        switch (idx) {
        case 0: dst = tmp.brand;       cap = sizeof(tmp.brand);       break;
        case 1: dst = tmp.model;       cap = sizeof(tmp.model);       break;
        case 2: dst = tmp.device;      cap = sizeof(tmp.device);      break;
        case 3: dst = tmp.android_ver; cap = sizeof(tmp.android_ver); break;
        case 4: dst = tmp.fingerprint; cap = sizeof(tmp.fingerprint); break;
        case 5: dst = tmp.krelease;    cap = sizeof(tmp.krelease);    break;
        case 6: dst = tmp.soc_serial;  cap = sizeof(tmp.soc_serial);  break;
        case 7: dst = tmp.soc_machine; cap = sizeof(tmp.soc_machine); break;
        default: dst = tmp.soc_id;     cap = sizeof(tmp.soc_id);      break;
        }
        while (*p && *p != '|') {
            if (j + 1 < cap) dst[j++] = *p;
            p++;
        }
        dst[j] = '\0';
        if (*p == '|') { p++; }
        else if (idx >= 5) break;
        else return -1;
    }

    while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
    ret = rebuild_spoof_buffers_locked(&tmp);
    if (ret == 0) {
        my_memcpy(&g_prof, &tmp, sizeof(g_prof));
    }
    a32_store_rel(&g_profile_lock, 0);
    return ret;
}

static int read_user_path(const char __user *filename, char *kbuf, size_t size)
{
    long r;
    if (!filename || size == 0) return 0;
    kbuf[0] = '\0';
    r = compat_strncpy_from_user(kbuf, filename, size);
    if (r <= 0 || (size_t)r >= size) return 0;
    kbuf[r] = '\0';
    normalize_path(kbuf);
    return 1;
}

// ==========================================
// MATCHERS & SUSFS-LIKE HIDING
// ==========================================
static int is_hidden_rom_str(const char *p)
{
    if (is_system_path(p)) {
        if (my_strstr(p, "/addon.d"))       return 1;
        if (my_strstr(p, "/nad-"))          return 1;
        if (my_strstr(p, "/wlfx0recovery")) return 1;
    }
    if (my_strstr(p, "custom-livedisplay")) return 1;
    if (my_strstr(p, "/CustomDoze"))        return 1;
    if (my_strstr(p, "/XiaomiParts"))       return 1;
    return 0;
}

static int is_susfs_hidden_str(const char *p)
{
    if (path_prefix_match(p, "/data/adb")) return 1;
    if (path_prefix_match(p, "/sbin/.magisk")) return 1;
    if (path_prefix_match(p, "/debug_ramdisk")) return 1;
    if (path_prefix_match(p, "/dev/magisk")) return 1;
    if (path_prefix_match(p, "/dev/.magisk")) return 1;

    if (my_streq(p, "/system/bin/su") || my_streq(p, "/system/xbin/su") ||
        my_streq(p, "/vendor/bin/su") || my_streq(p, "/sbin/su"))
        return 1;
    if (my_streq(p, "/system/bin/ksu") || my_streq(p, "/system/xbin/ksu"))
        return 1;
    if (my_streq(p, "/system/bin/magisk") || my_streq(p, "/system/xbin/magisk"))
        return 1;
    if (my_streq(p, "/system/bin/apd") || my_streq(p, "/system/xbin/apd"))
        return 1;
    return 0;
}

static int is_hidden_for_app(const char *p)
{
    if (READ_ONCE_INT(g_block_vendor_camera) &&
        (my_streq(p, "/vendor/etc/camera") ||
         my_strstr(p, "/vendor/etc/camera/")))
        return 1;
    return is_hidden_rom_str(p) || is_susfs_hidden_str(p);
}

__attribute__((used)) static int is_hidden_rom_user_path(const char __user *filename)
{
    char kfilename[512];
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return 0;
    return is_hidden_for_app(kfilename);
}

static int is_rom_dirent(const char *name)
{
    if (my_streq(name, "addon.d")) return 1;
    if (my_strncmp(name, "nad-", 4) == 0) return 1;
    if (my_strncmp(name, "wlfx0recovery", 13) == 0) return 1;
    if (my_strncmp(name, "custom-livedisplay", 18) == 0) return 1;
    if (my_streq(name, "CustomDoze")) return 1;
    if (my_streq(name, "XiaomiParts")) return 1;
    return 0;
}

static int should_hide_dirent(const char *name, int filter_type)
{
    if (is_rom_dirent(name)) return 1;

    if (filter_type == 1) {
        if (my_streq(name, "adb") || my_streq(name, "magisk") ||
            my_streq(name, "ksu") || my_streq(name, "apatch") ||
            my_streq(name, "susfs") || my_streq(name, ".magisk"))
            return 1;
    } else if (filter_type == 2) {
        if (my_streq(name, "magisk") || my_streq(name, "ksu") ||
            my_streq(name, "apatch") || my_streq(name, "susfs") ||
            my_streq(name, ".magisk") || my_streq(name, "ksud") ||
            my_streq(name, "apd"))
            return 1;
    } else if (filter_type == 3) {
        if (my_streq(name, "su") || my_streq(name, "magisk") ||
            my_streq(name, "ksu") || my_streq(name, "ksud") ||
            my_streq(name, "apd") || my_streq(name, "resetprop") ||
            my_streq(name, "susfs") || my_streq(name, "magiskpolicy") ||
            my_streq(name, "magiskinit"))
            return 1;
    } else if (filter_type == 4) {
        if (READ_ONCE_INT(g_block_vendor_camera) && my_streq(name, "camera"))
            return 1;
    }
    return 0;
}

static int is_build_prop_path(const char *p)
{
    if (!my_strend(p, "/build.prop")) return 0;
    return is_system_path(p);
}

static void mask_all_equal_len(char __user *ubuf, long off, char *kbuf, const char *needle, const char *repl)
{
    size_t nlen = my_strlen(needle);
    long start = 0;
    long pos;
    if (nlen == 0 || nlen != my_strlen(repl)) return;
    while ((pos = my_find(kbuf + start, needle)) >= 0) {
        long abs_pos = start + pos;
        size_t i;
        compat_copy_to_user(ubuf + off + abs_pos, repl, nlen);
        for (i = 0; i < nlen; i++) kbuf[abs_pos + (long)i] = repl[i];
        start = abs_pos + (long)nlen;
    }
}

static void mask_mounts(char __user *buf, long ret)
{
    char kbuf[512];
    long off = 0;
    if (!buf || ret <= 0) return;

    while (off < ret) {
        long rem = ret - off;
        long chunk = rem > 511 ? 511 : rem;
        long copied = compat_strncpy_from_user(kbuf, buf + off, chunk);
        long pos, start;
        if (copied <= 0) break;
        if (copied > chunk) copied = chunk;
        kbuf[copied] = '\0';

        start = 0;
        while ((pos = my_find(kbuf + start, "adb /dev/usb-ffs/adb")) >= 0) {
            long p = start + pos;
            compat_copy_to_user(buf + off + p, "ffs", 3);
            compat_copy_to_user(buf + off + p + 17, "ffs", 3);
            kbuf[p] = 'f'; kbuf[p+1] = 'f'; kbuf[p+2] = 's';
            kbuf[p+17] = 'f'; kbuf[p+18] = 'f'; kbuf[p+19] = 's';
            start = p + 20;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "/dev/usb-ffs/adb")) >= 0) {
            long p = start + pos;
            compat_copy_to_user(buf + off + p + 13, "ffs", 3);
            kbuf[p+13] = 'f'; kbuf[p+14] = 'f'; kbuf[p+15] = 's';
            start = p + 16;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "functionfs adb")) >= 0) {
            long p = start + pos;
            compat_copy_to_user(buf + off + p + 11, "ffs", 3);
            kbuf[p+11] = 'f'; kbuf[p+12] = 'f'; kbuf[p+13] = 's';
            start = p + 14;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "release_agent=/sbin/")) >= 0) {
            long p = start + pos;
            compat_copy_to_user(buf + off + p + 14, "/none/", 6);
            kbuf[p+15] = 'n'; kbuf[p+16] = 'o'; kbuf[p+17] = 'n'; kbuf[p+18] = 'e';
            start = p + 20;
        }

        mask_all_equal_len(buf, off, kbuf, "magisk", "nonexx");
        mask_all_equal_len(buf, off, kbuf, "/ksu", "/xyz");
        mask_all_equal_len(buf, off, kbuf, "apatch", "nonexx");
        mask_all_equal_len(buf, off, kbuf, "susfs", "nonex");

        if (copied < chunk || rem <= 511) break;
        off += 480;
    }
}

// ==========================================
// HOOKS
// ==========================================
static void classify_open(const char *kfilename, int app, int *kind_out)
{
    *kind_out = 0;

    if (app && is_hidden_for_app(kfilename)) {
        *kind_out = -2;
        return;
    }
    if (app && ((my_strncmp(kfilename, "/proc/", 6) == 0 &&
        (my_strend(kfilename, "/mounts") || my_strend(kfilename, "/mountinfo"))) ||
        my_streq(kfilename, "mounts") || my_streq(kfilename, "mountinfo"))) {
        *kind_out = 7; return;
    }
    if (my_streq(kfilename, "/proc/version"))                        *kind_out = 2;
    else if (my_streq(kfilename, "/sys/devices/soc0/serial_number")) *kind_out = 3;
    else if (my_streq(kfilename, "/sys/devices/soc0/machine"))       *kind_out = 4;
    else if (my_streq(kfilename, "/sys/devices/soc0/soc_id"))        *kind_out = 5;
    else if (my_streq(kfilename, "/proc/cpuinfo"))                   *kind_out = 6;
    else if (app && my_streq(kfilename, "/proc/uptime"))             *kind_out = 8;
    else if (is_build_prop_path(kfilename))                          *kind_out = 1;
    else if (app && my_streq_dir(kfilename, "/data"))                *kind_out = 11;
    else if (app && (my_streq_dir(kfilename, "/sdcard") ||
                     my_streq_dir(kfilename, "/storage/emulated/0") ||
                     my_streq_dir(kfilename, "/data/local/tmp")))    *kind_out = 12;
    else if (app && (my_streq_dir(kfilename, "/system/bin") ||
                     my_streq_dir(kfilename, "/system/xbin") ||
                     my_streq_dir(kfilename, "/vendor/bin")))       *kind_out = 13;
    else if (app && READ_ONCE_INT(g_block_vendor_camera) &&
             my_streq_dir(kfilename, "/vendor/etc"))                 *kind_out = 14;
}

__attribute__((used)) static void before_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    const char __user *filename;
    char kfilename[512];
    int app, kind;

    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled)) return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return;

    app = is_uid_app();
    classify_open(kfilename, app, &kind);
    args->local.data0 = (long)kind;

    if (kind < 0) {
        args->skip_origin = 1;
        args->ret = (long)kind;
        args->local.data0 = 0;
    }
}

__attribute__((used)) static void after_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    long fd = (long)args->ret;
    int kind = (int)args->local.data0;
    if (fd >= 0 && kind > 0) {
        track_add(TRACK_OWNER_ID(), (int)fd, kind);
    }
}

#ifdef __NR_openat2
__attribute__((used)) static void before_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    before_openat(args, udata);
}

__attribute__((used)) static void after_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    after_openat(args, udata);
}
#endif

static int get_fake_src(const struct spoof_buffers *b, int kind, const char **src, size_t *slen)
{
    switch (kind) {
    case 1: *src = b->build_prop;   *slen = b->build_prop_len;   return 1;
    case 2: *src = b->proc_version; *slen = b->proc_version_len; return 1;
    case 3: *src = b->soc_serial;   *slen = b->soc_serial_len;   return 1;
    case 4: *src = b->soc_machine;  *slen = b->soc_machine_len;  return 1;
    case 5: *src = b->soc_id;       *slen = b->soc_id_len;       return 1;
    case 6: *src = b->cpuinfo;      *slen = b->cpuinfo_len;      return 1;
    default: return 0;
    }
}

__attribute__((used)) static void before_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    size_t off, slen, count, rem;
    struct spoof_buffers *b;
    const char *src;
    char __user *buf;
    long copied;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, &off)) return;
    if (kind == 7 || kind == 8 || kind >= 11) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    if (!buf || count == 0) return;

    b = acquire_active_buf();
    if (!b || !get_fake_src(b, kind, &src, &slen)) {
        release_active_buf(b);
        return;
    }

    if (off >= slen) {
        release_active_buf(b);
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    rem = slen - off;
    if (count > rem) count = rem;

    copied = safe_copy_to_user_bytes(buf, src + off, count);
    release_active_buf(b);
    if (copied <= 0) return;

    track_set_offset(TRACK_OWNER_ID(), fd, off + (size_t)copied);
    args->skip_origin = 1;
    args->ret = copied;
}

__attribute__((used)) static void after_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    size_t off;
    long ret;
    char __user *buf;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, &off)) return;

    ret = (long)args->ret;
    if (ret <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);

    if (kind == 7) {
        mask_mounts(buf, ret);
        return;
    }

    if (kind == 8 && off == 0 && g_uptime_offset_sec > 0) {
