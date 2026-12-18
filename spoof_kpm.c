#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.9.9");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("user");
KPM_DESCRIPTION("System and hardware spoofer");

/*
 * 0: compat_copy_to_user di <kputils.h> mengembalikan jumlah byte yang BERHASIL disalin (>0 = sukses).
 */
#define KPM_COPY_RETURNS_UNCOPIED 0

/*
 * Jika SDK KPM Anda menyediakan current_tgid() / task_tgid_vnr(), ganti makro ini
 * agar tracking FD terisolasi per-proses (tgid), bukan per-UID.
 */
#define TRACK_OWNER_ID() ((int)current_uid())

#define READ_ONCE_INT(x)      (*(const volatile int *)&(x))
#define WRITE_ONCE_INT(x, v)  (*(volatile int *)&(x) = (v))
#define READ_ONCE_U32(x)      (*(const volatile unsigned int *)&(x))
#define WRITE_ONCE_U32(x, v)  (*(volatile unsigned int *)&(x) = (v))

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

static int my_parse_uint(const char *s, unsigned int *out)
{
    unsigned int val = 0;
    if (!s || !*s) return -1;
    while (*s) {
        if (*s < '0' || *s > '9') return -1;
        val = val * 10U + (unsigned int)(*s - '0');
        s++;
    }
    *out = val;
    return 0;
}

static void extract_fp_parts(const char *fp, char *bld_out, size_t bld_cap, char *inc_out, size_t inc_cap)
{
    const char *p = fp;
    size_t j;

    my_strlcpy(bld_out, "QKQ1.190910.002", bld_cap);
    my_strlcpy(inc_out, "1", inc_cap);
    if (!fp) return;

    while (*p && *p != ':') p++;
    if (*p != ':') return;
    p++;
    while (*p && *p != '/') p++;
    if (*p != '/') return;
    p++;

    j = 0;
    while (*p && *p != '/') {
        if (j + 1 < bld_cap) bld_out[j++] = *p;
        p++;
    }
    if (j > 0) bld_out[j] = '\0';
    if (*p != '/') return;
    p++;

    j = 0;
    while (*p && *p != ':') {
        if (j + 1 < inc_cap) inc_out[j++] = *p;
        p++;
    }
    if (j > 0) inc_out[j] = '\0';
}

static const char *android_ver_to_sdk(const char *ver)
{
    if (my_streq(ver, "10")) return "29";
    if (my_streq(ver, "11")) return "30";
    if (my_streq(ver, "12")) return "31";
    if (my_streq(ver, "13")) return "33";
    if (my_streq(ver, "14")) return "34";
    if (my_streq(ver, "9"))  return "28";
    if (my_streq(ver, "8.1") || my_streq(ver, "8.1.0")) return "27";
    if (my_streq(ver, "8.0") || my_streq(ver, "8.0.0")) return "26";
    return "29";
}

struct cpu_topo {
    int big_start;
    const char *l_imp;
    const char *l_var;
    const char *l_part;
    const char *l_rev;
    const char *b_imp;
    const char *b_var;
    const char *b_part;
    const char *b_rev;
};

static void get_cpu_topology(const char *soc, struct cpu_topo *t)
{
    /* Default: SDM660 / SDM636 / SDM632 / SM6125 (Kryo 260) */
    t->big_start = 4;
    t->l_imp = "0x51"; t->l_var = "0xa"; t->l_part = "0x801"; t->l_rev = "2";
    t->b_imp = "0x51"; t->b_var = "0xa"; t->b_part = "0x800"; t->b_rev = "2";

    if (!soc) return;

    if (my_streq(soc, "SDM439") || my_streq(soc, "SDM450")) {
        t->big_start = 8;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd03"; t->l_rev = "4";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd03"; t->b_rev = "4";
    } else if (my_streq(soc, "SM4250")) {
        t->big_start = 4;
        t->l_imp = "0x51"; t->l_var = "0x7"; t->l_part = "0x803"; t->l_rev = "12";
        t->b_imp = "0x51"; t->b_var = "0x6"; t->b_part = "0x802"; t->b_rev = "13";
    } else if (my_streq(soc, "SDM710") || my_streq(soc, "SDM712")) {
        t->big_start = 6;
        t->l_imp = "0x51"; t->l_var = "0x7"; t->l_part = "0x803"; t->l_rev = "12";
        t->b_imp = "0x51"; t->b_var = "0x6"; t->b_part = "0x802"; t->b_rev = "13";
    } else if (my_streq(soc, "SDM845")) {
        t->big_start = 4;
        t->l_imp = "0x51"; t->l_var = "0x7"; t->l_part = "0x803"; t->l_rev = "12";
        t->b_imp = "0x51"; t->b_var = "0x6"; t->b_part = "0x802"; t->b_rev = "13";
    } else if (my_streq(soc, "SM6150") || my_streq(soc, "SM7150") || my_streq(soc, "SM7125")) {
        t->big_start = 6;
        t->l_imp = "0x51"; t->l_var = "0xd"; t->l_part = "0x805"; t->l_rev = "14";
        t->b_imp = "0x51"; t->b_var = "0xd"; t->b_part = "0x804"; t->b_rev = "14";
    } else if (my_streq(soc, "SM7250")) {
        t->big_start = 6;
        t->l_imp = "0x51"; t->l_var = "0xf"; t->l_part = "0x805"; t->l_rev = "0";
        t->b_imp = "0x51"; t->b_var = "0xe"; t->b_part = "0x804"; t->b_rev = "0";
    } else if (my_streq(soc, "SM8150")) {
        t->big_start = 4;
        t->l_imp = "0x51"; t->l_var = "0xd"; t->l_part = "0x805"; t->l_rev = "14";
        t->b_imp = "0x51"; t->b_var = "0xd"; t->b_part = "0x804"; t->b_rev = "14";
    }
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

#define MAX_ALLOW_UIDS 8
static unsigned int g_allow_uids[MAX_ALLOW_UIDS];
static volatile int g_allow_uid_cnt = 0;

static int is_uid_allowed(unsigned int uid)
{
    int i, cnt = a32_load_acq(&g_allow_uid_cnt);
    if (cnt > MAX_ALLOW_UIDS) cnt = MAX_ALLOW_UIDS;
    for (i = 0; i < cnt; i++) {
        if (READ_ONCE_U32(g_allow_uids[i]) == uid) return 1;
    }
    return 0;
}

static int is_uid_app(void)
{
    unsigned int uid = (unsigned int)current_uid();
    if ((uid % 100000U) < 10000U) return 0;
    if (is_uid_allowed(uid)) return 0;
    return 1;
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
    char   build_prop[2048];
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
    struct cpu_topo topo;
    char bld_id[64];
    char inc_ver[64];
    const char *sdk_ver;
    int core;
    if (!b) return -2;

    extract_fp_parts(p->fingerprint, bld_id, sizeof(bld_id), inc_ver, sizeof(inc_ver));
    sdk_ver = android_ver_to_sdk(p->android_ver);
    get_cpu_topology(p->soc_machine, &topo);

    b->build_prop[0] = '\0';
    my_strlcat(b->build_prop, "ro.build.id=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, bld_id, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.display.id=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.incremental=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.sdk=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, sdk_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.release=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->android_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.brand=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->brand, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.manufacturer=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->brand, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.model=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->model, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.name=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.device=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.product=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.fingerprint=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->fingerprint, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.description=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "-user ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->android_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, bld_id, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " release-keys\nro.build.flavor=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "-user\nro.build.tags=release-keys\nro.build.type=user\nro.build.user=android-build\nro.build.characteristics=default\nro.board.platform=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->soc_machine, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\n", sizeof(b->build_prop));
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
        int is_big = (core >= topo.big_start);
        num[0] = (char)('0' + core);
        num[1] = '\0';
        my_strlcat(b->cpuinfo, "processor\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, num, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nBogoMIPS\t: 38.40\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU implementer\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_imp : topo.l_imp, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU architecture: 8\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU variant\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_var : topo.l_var, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU part\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_part : topo.l_part, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU revision\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_rev : topo.l_rev, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\n\n", sizeof(b->cpuinfo));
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
        char kbuf[64];
        char newbuf[64];
        long copied = compat_strncpy_from_user(kbuf, buf, ret > 63 ? 63 : ret);
        if (copied > 0) {
            long sec = 0;
            int d1 = 0, d2 = 0;
            int i = 0, n = 0, j = 0;
            char num[32];
            size_t count;

            if (copied > 63) copied = 63;
            kbuf[copied] = '\0';

            while (kbuf[i] >= '0' && kbuf[i] <= '9') {
                sec = sec * 10 + (kbuf[i] - '0');
                i++;
            }
            if (kbuf[i] == '.') {
                i++;
                if (kbuf[i] >= '0' && kbuf[i] <= '9') { d1 = kbuf[i] - '0'; i++; }
                if (kbuf[i] >= '0' && kbuf[i] <= '9') { d2 = kbuf[i] - '0'; i++; }
                while (kbuf[i] >= '0' && kbuf[i] <= '9') i++;
            }
            sec += g_uptime_offset_sec;

            if (sec == 0) num[n++] = '0';
            while (sec > 0 && n < (int)sizeof(num)) {
                num[n++] = (char)('0' + (sec % 10));
                sec /= 10;
            }
            while (n > 0 && j < (int)sizeof(newbuf) - 1) {
                newbuf[j++] = num[--n];
            }
            if (j < (int)sizeof(newbuf) - 3) {
                newbuf[j++] = '.';
                newbuf[j++] = (char)('0' + d1);
                newbuf[j++] = (char)('0' + d2);
            }
            while (kbuf[i] && j < (int)sizeof(newbuf) - 1) {
                newbuf[j++] = kbuf[i++];
            }
            newbuf[j] = '\0';

            count = (size_t)syscall_argn(args, 2);
            if (count > 0) {
                size_t w = (size_t)j > count ? count : (size_t)j;
                long written = safe_copy_to_user_bytes(buf, newbuf, w);
                if (written > 0) {
                    track_set_offset(TRACK_OWNER_ID(), fd, (size_t)ret);
                    args->ret = written;
                }
            }
        }
    }
}

#ifdef KPM_NR_PREAD
__attribute__((used)) static void before_pread(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    struct spoof_buffers *b;
    const char *src;
    size_t slen, count, pos;
    char __user *buf;
    long copied;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, NULL)) return;
    if (kind == 7 || kind == 8 || kind >= 11) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    pos   = (size_t)syscall_argn(args, 3);
    if (!buf || count == 0) return;

    b = acquire_active_buf();
    if (!b || !get_fake_src(b, kind, &src, &slen)) {
        release_active_buf(b);
        return;
    }

    if (pos >= slen) {
        release_active_buf(b);
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    if (count > slen - pos) count = slen - pos;

    copied = safe_copy_to_user_bytes(buf, src + pos, count);
    release_active_buf(b);
    if (copied <= 0) return;

    args->skip_origin = 1;
    args->ret = copied;
}
#endif

#ifdef __NR_lseek
__attribute__((used)) static void after_lseek(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    long new_off = (long)args->ret;
    int kind;
    if (fd >= 0 && new_off >= 0 && READ_ONCE_INT(g_enabled)) {
        if (track_get(TRACK_OWNER_ID(), fd, &kind, NULL)) {
            track_set_offset(TRACK_OWNER_ID(), fd, (size_t)new_off);
        }
    }
}
#endif

#ifdef __NR_dup
__attribute__((used)) static void after_dup(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    int oldfd = (int)syscall_argn(args, 0);
    int newfd = (int)args->ret;
    if (oldfd >= 0 && newfd >= 0) {
        track_dup(TRACK_OWNER_ID(), oldfd, newfd);
    }
}
#endif

#ifdef __NR_dup3
__attribute__((used)) static void after_dup3(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int oldfd = (int)syscall_argn(args, 0);
    int newfd = (int)args->ret;
    if (oldfd >= 0 && newfd >= 0) {
        track_dup(TRACK_OWNER_ID(), oldfd, newfd);
    }
}
#endif

// ==========================================
// GETDENTS64 SAFE FILTER (AFTER HOOK ONLY)
// ==========================================
#ifdef __NR_getdents64
__attribute__((used)) static void after_getdents64(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd;
    long ret;
    char __user *dirp;
    int filter_type;
    int kind;
    long in_off = 0;
    long out_off = 0;
    unsigned char hdr[19];
    char name[256];

    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;

    ret = (long)args->ret;
    if (ret <= 0) return;

    fd = (int)syscall_argn(args, 0);
    dirp = (char __user *)syscall_argn(args, 1);
    if (!dirp) return;

    if (track_get(TRACK_OWNER_ID(), fd, &kind, NULL) && kind >= 11) {
        filter_type = kind - 10;
    } else {
        filter_type = 0;
    }

    while (in_off + 19 <= ret) {
        unsigned short reclen;
        size_t namelen;
        int hide;
        long r;

        if (my_copy_from_user_bin(hdr, dirp + in_off, 19) != 19) break;

        reclen = (unsigned short)(hdr[16] | ((unsigned short)hdr[17] << 8));
        if (reclen < 19 || in_off + (long)reclen > ret) break;

        namelen = reclen - 19;
        if (namelen > 255) namelen = 255;

        name[0] = '\0';
        r = compat_strncpy_from_user(name, dirp + in_off + 19, namelen);
        if (r < 0) break;
        if ((size_t)r < sizeof(name)) name[r] = '\0';
        else name[sizeof(name) - 1] = '\0';

        hide = should_hide_dirent(name, filter_type);

        if (!hide) {
            if (out_off != in_off) {
                long rem = (long)reclen;
                long done = 0;
                char tmp[512];
                while (rem > 0) {
                    long chunk = rem > (long)sizeof(tmp) ? (long)sizeof(tmp) : rem;
                    if (my_copy_from_user_bin(tmp, dirp + in_off + done, (size_t)chunk) != chunk) break;
                    compat_copy_to_user(dirp + out_off + done, tmp, (size_t)chunk);
                    done += chunk;
                    rem -= chunk;
                }
            }
            out_off += (long)reclen;
        }
        in_off += (long)reclen;
    }

    if (in_off > 0) {
        args->ret = out_off;
    }
}
#endif

// ==========================================
// CLOCK_GETTIME (UPTIME SPOOF)
// ==========================================
#ifdef __NR_clock_gettime
__attribute__((used)) static void before_clock_gettime(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled) || g_uptime_offset_sec == 0 || !is_uid_app()) return;
    {
        int clockid = (int)syscall_argn(args, 0);
        if (clockid == 1 || clockid == 4 || clockid == 6 || clockid == 7) {
            args->local.data0 = (long)syscall_argn(args, 1);
        }
    }
}

__attribute__((used)) static void after_clock_gettime(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
#if __SIZEOF_LONG__ == 8
    void __user *user_tp = (void __user *)args->local.data0;
    long ktp[2];

    if (!user_tp || (long)args->ret != 0) return;
    if (my_copy_from_user_bin(ktp, user_tp, sizeof(ktp)) != (long)sizeof(ktp)) return;
    ktp[0] += g_uptime_offset_sec;
    compat_copy_to_user(user_tp, ktp, sizeof(ktp));
#else
    (void)args;
#endif
}
#endif

#ifdef __NR_clock_gettime64
__attribute__((used)) static void before_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled) || g_uptime_offset_sec == 0 || !is_uid_app()) return;
    {
        int clockid = (int)syscall_argn(args, 0);
        if (clockid == 1 || clockid == 4 || clockid == 6 || clockid == 7) {
            args->local.data0 = (long)syscall_argn(args, 1);
        }
    }
}

__attribute__((used)) static void after_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    void __user *user_tp = (void __user *)args->local.data0;
    long long ktp[2];

    if (!user_tp || (long)args->ret != 0) return;
    if (my_copy_from_user_bin(ktp, user_tp, sizeof(ktp)) != (long)sizeof(ktp)) return;
    ktp[0] += g_uptime_offset_sec;
    compat_copy_to_user(user_tp, ktp, sizeof(ktp));
}
#endif

__attribute__((used)) static void before_close(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    if (fd >= 0) {
        track_remove(TRACK_OWNER_ID(), fd);
    }
}

__attribute__((used)) static void after_uname(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    long ret;
    struct my_utsname __user *name;
    struct spoof_buffers *b;
    char buf[65];
    size_t i, len;

    if (!READ_ONCE_INT(g_enabled)) return;
    ret = (long)args->ret;
    name = (struct my_utsname __user *)syscall_argn(args, 0);
    if (ret != 0 || !name) return;

    b = acquire_active_buf();
    if (b && b->krelease[0]) {
        len = my_strlen(b->krelease);
        if (len > 64) len = 64;
        for (i = 0; i < 65; i++) buf[i] = 0;
        for (i = 0; i < len; i++) buf[i] = b->krelease[i];
        compat_copy_to_user(name->release, buf, sizeof(buf));
    }
    release_active_buf(b);

    {
        const char *v = "#1 SMP PREEMPT";
        len = my_strlen(v);
        for (i = 0; i < 65; i++) buf[i] = 0;
        for (i = 0; i < len && i < 64; i++) buf[i] = v[i];
        compat_copy_to_user(name->version, buf, sizeof(buf));
    }
}

__attribute__((used)) static void before_faccessat(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}

#ifdef __NR_faccessat2
__attribute__((used)) static void before_faccessat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

#ifdef KPM_NR_FSTATAT
__attribute__((used)) static void before_fstatat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

#ifdef __NR_readlinkat
__attribute__((used)) static void before_readlinkat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

// ==========================================
// CTL & LIFECYCLE
// ==========================================
__attribute__((used)) static long spoof_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    if (!ctl_args) { reply_user(out_msg, outlen, "ERR: empty args"); return -1; }

    if (my_streq(ctl_args, "on"))  { WRITE_ONCE_INT(g_enabled, 1); reply_user(out_msg, outlen, "spoof: ON");  return 0; }
    if (my_streq(ctl_args, "off")) { WRITE_ONCE_INT(g_enabled, 0); reply_user(out_msg, outlen, "spoof: OFF"); return 0; }

    if (my_streq(ctl_args, "probe-copy")) {
        char msg[64];
        long r = (out_msg && outlen >= 4) ? compat_copy_to_user(out_msg, "TEST", 4) : -1;
        long v = r < 0 ? -r : r;
        char num[24];
        int n = 0, j;

        msg[0] = '\0';
        my_strlcat(msg, "probe-copy ret=", sizeof(msg));
        if (r < 0) my_strlcat(msg, "-", sizeof(msg));
        if (v == 0) num[n++] = '0';
        while (v > 0 && n < (int)sizeof(num)) {
            num[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
        j = (int)my_strlen(msg);
        while (n > 0 && j < (int)sizeof(msg) - 1) msg[j++] = num[--n];
        msg[j] = '\0';

        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_strncmp(ctl_args, "allow-uid|", 10) == 0) {
        unsigned int uid = 0;
        int i, cnt;
        if (my_parse_uint(ctl_args + 10, &uid) != 0) {
            reply_user(out_msg, outlen, "ERR: bad uid");
            return -1;
        }
        while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
        cnt = a32_load_acq(&g_allow_uid_cnt);
        for (i = 0; i < cnt && i < MAX_ALLOW_UIDS; i++) {
            if (READ_ONCE_U32(g_allow_uids[i]) == uid) {
                a32_store_rel(&g_profile_lock, 0);
                reply_user(out_msg, outlen, "OK");
                return 0;
            }
        }
        if (cnt >= MAX_ALLOW_UIDS) {
            a32_store_rel(&g_profile_lock, 0);
            reply_user(out_msg, outlen, "ERR: allow list full");
            return -1;
        }
        WRITE_ONCE_U32(g_allow_uids[cnt], uid);
        a32_store_rel(&g_allow_uid_cnt, cnt + 1);
        a32_store_rel(&g_profile_lock, 0);
        reply_user(out_msg, outlen, "OK");
        return 0;
    }

    if (my_streq(ctl_args, "clear-uid")) {
        while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
        a32_store_rel(&g_allow_uid_cnt, 0);
        a32_store_rel(&g_profile_lock, 0);
        reply_user(out_msg, outlen, "OK");
        return 0;
    }

    if (my_streq(ctl_args, "status")) {
        char msg[256];
        msg[0] = '\0';
        while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
        my_strlcat(msg, READ_ONCE_INT(g_enabled) ? "ON|" : "OFF|", sizeof(msg));
        my_strlcat(msg, g_prof.brand, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_prof.model, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_prof.soc_machine, sizeof(msg));
        a32_store_rel(&g_profile_lock, 0);
        my_strlcat(msg, READ_ONCE_INT(g_block_vendor_camera) ? "|cam=on" : "|cam=off", sizeof(msg));
        my_strlcat(msg, "|uptime=on|pathhide=on", sizeof(msg));
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_streq(ctl_args, "camera-block on"))  { WRITE_ONCE_INT(g_block_vendor_camera, 1); reply_user(out_msg, outlen, "OK"); return 0; }
    if (my_streq(ctl_args, "camera-block off")) { WRITE_ONCE_INT(g_block_vendor_camera, 0); reply_user(out_msg, outlen, "OK"); return 0; }

    if (my_strncmp(ctl_args, "set|", 4) == 0) {
        int r = parse_and_set_profile(ctl_args + 4);
        if (r == 0) {
            WRITE_ONCE_INT(g_enabled, 1);
            reply_user(out_msg, outlen, "OK");
            return 0;
        }
        reply_user(out_msg, outlen, r == -2 ? "ERR: busy, retry" : "ERR: bad format");
        return -1;
    }

    reply_user(out_msg, outlen, "ERR: unknown cmd");
    return -1;
}

__attribute__((used)) static long spoof_init(const char *args, const char *event __attribute__((unused)), void *reserved __attribute__((unused)))
{
    generate_uptime_offset();
    while (!a32_cas_acq(&g_profile_lock, 0, 1)) {}
    rebuild_spoof_buffers_locked(&g_prof);
    a32_store_rel(&g_profile_lock, 0);

    if (args && my_strncmp(args, "set|", 4) == 0) {
        parse_and_set_profile(args + 4);
    }

    hook_syscalln(__NR_openat, 4, before_openat, after_openat, NULL);
#ifdef __NR_openat2
    hook_syscalln(__NR_openat2, 4, before_openat2, after_openat2, NULL);
#endif
    hook_syscalln(__NR_read, 3, before_read, after_read, NULL);
#ifdef KPM_NR_PREAD
    hook_syscalln(KPM_NR_PREAD, 4, before_pread, NULL, NULL);
#endif
#ifdef __NR_lseek
    hook_syscalln(__NR_lseek, 3, NULL, after_lseek, NULL);
#endif
#ifdef __NR_dup
    hook_syscalln(__NR_dup, 1, NULL, after_dup, NULL);
#endif
#ifdef __NR_dup3
    hook_syscalln(__NR_dup3, 3, NULL, after_dup3, NULL);
#endif
#ifdef __NR_getdents64
    hook_syscalln(__NR_getdents64, 3, NULL, after_getdents64, NULL);
#endif
    hook_syscalln(__NR_close, 1, before_close, NULL, NULL);
    hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);
    hook_syscalln(__NR_faccessat, 3, before_faccessat, NULL, NULL);
#ifdef __NR_clock_gettime
    hook_syscalln(__NR_clock_gettime, 2, before_clock_gettime, after_clock_gettime, NULL);
#endif
#ifdef __NR_clock_gettime64
    hook_syscalln(__NR_clock_gettime64, 2, before_clock_gettime64, after_clock_gettime64, NULL);
#endif
#ifdef __NR_faccessat2
    hook_syscalln(__NR_faccessat2, 4, before_faccessat2, NULL, NULL);
#endif
#ifdef KPM_NR_FSTATAT
    hook_syscalln(KPM_NR_FSTATAT, 4, before_fstatat, NULL, NULL);
#endif
#ifdef __NR_readlinkat
    hook_syscalln(__NR_readlinkat, 4, before_readlinkat, NULL, NULL);
#endif
    return 0;
}

__attribute__((used)) static long spoof_exit(void *reserved __attribute__((unused)))
{
    unhook_syscalln(__NR_openat, before_openat, after_openat);
#ifdef __NR_openat2
    unhook_syscalln(__NR_openat2, before_openat2, after_openat2);
#endif
    unhook_syscalln(__NR_read, before_read, after_read);
#ifdef KPM_NR_PREAD
    unhook_syscalln(KPM_NR_PREAD, before_pread, NULL);
#endif
#ifdef __NR_lseek
    unhook_syscalln(__NR_lseek, NULL, after_lseek);
#endif
#ifdef __NR_dup
    unhook_syscalln(__NR_dup, NULL, after_dup);
#endif
#ifdef __NR_dup3
    unhook_syscalln(__NR_dup3, NULL, after_dup3);
#endif
#ifdef __NR_getdents64
    unhook_syscalln(__NR_getdents64, NULL, after_getdents64);
#endif
    unhook_syscalln(__NR_close, before_close, NULL);
    unhook_syscalln(__NR_uname, NULL, after_uname);
    unhook_syscalln(__NR_faccessat, before_faccessat, NULL);
#ifdef __NR_clock_gettime
    unhook_syscalln(__NR_clock_gettime, before_clock_gettime, after_clock_gettime);
#endif
#ifdef __NR_clock_gettime64
    unhook_syscalln(__NR_clock_gettime64, before_clock_gettime64, after_clock_gettime64);
#endif
#ifdef __NR_faccessat2
    unhook_syscalln(__NR_faccessat2, before_faccessat2, NULL);
#endif
#ifdef KPM_NR_FSTATAT
    unhook_syscalln(KPM_NR_FSTATAT, before_fstatat, NULL);
#endif
#ifdef __NR_readlinkat
    unhook_syscalln(__NR_readlinkat, before_readlinkat, NULL);
#endif
    return 0;
}

KPM_INIT(spoof_init);
KPM_CTL0(spoof_ctl0);
KPM_EXIT(spoof_exit);
