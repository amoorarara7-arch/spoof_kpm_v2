#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("2.0.0");
KPM_LICENSE("GPL v2");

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
// HELPER MANDIRI
// ==========================================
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

// FIX: tmp init ke 0 agar NUL byte dari compat_strncpy_from_user(count=1) benar
static long my_copy_from_user_bin(void *dst, const void __user *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const char __user *s = (const char __user *)src;
    size_t i;
    for (i = 0; i < n; i++) {
        char tmp = 0;
        long r = compat_strncpy_from_user(&tmp, s + i, 1);
        if (r < 0) return r;
        d[i] = (unsigned char)tmp;
    }
    return (long)n;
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
// PROFIL DINAMIS
// ==========================================
struct my_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static int  g_enabled               = 1;
static volatile int g_updating      = 0;
static int  g_block_vendor_camera   = 0;
static long g_uptime_offset_sec     = 0;

static char g_brand[64]        = "Xiaomi";
static char g_model[64]        = "Redmi Note 7";
static char g_device[64]       = "lavender";
static char g_android_ver[16]  = "10";
static char g_fingerprint[256] = "xiaomi/lavender/lavender:10/QKQ1.190910.002/V12.5.1.0.QFGMIXM:user/release-keys";
static char g_krelease[65]     = "4.4.205-perf-g7a8b9c0";
static char g_soc_serial[32]   = "29481057";
static char g_soc_machine[32]  = "SDM660";
static char g_soc_id[16]       = "317";

static char   fake_build_prop[1024];
static size_t g_build_prop_len;
static char   fake_proc_version[256];
static size_t g_proc_version_len;
static char   fake_soc_serial[36];
static size_t g_soc_serial_len;
static char   fake_soc_machine[36];
static size_t g_soc_machine_len;
static char   fake_soc_id[20];
static size_t g_soc_id_len;
static char   fake_cpuinfo[2560];
static size_t g_cpuinfo_len;

// ==========================================
// TRACKING TABLE
// ==========================================
#define TRACK_CAP 1024

struct track_ent {
    int    in_use;
    int    uid;
    int    fd;
    int    kind;
    size_t offset;
};

static struct track_ent g_track[TRACK_CAP];

static void track_add(int uid, int fd, int kind)
{
    int i, empty = -1;
    for (i = 0; i < TRACK_CAP; i++) {
        if (g_track[i].in_use) {
            if (g_track[i].uid == uid && g_track[i].fd == fd) {
                g_track[i].kind = kind;
                g_track[i].offset = 0;
                return;
            }
        } else if (empty < 0) {
            empty = i;
        }
    }
    // FIX: bila tabel penuh, jangan overwrite slot 0 (bisa jadi fd orang lain)
    if (empty < 0) return;
    g_track[empty].in_use = 1;
    g_track[empty].uid    = uid;
    g_track[empty].fd     = fd;
    g_track[empty].kind   = kind;
    g_track[empty].offset = 0;
}

static struct track_ent *track_find(int uid, int fd)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (g_track[i].in_use && g_track[i].uid == uid && g_track[i].fd == fd)
            return &g_track[i];
    }
    return NULL;
}

static void track_remove(int uid, int fd)
{
    struct track_ent *e = track_find(uid, fd);
    if (e) e->in_use = 0;
}

// ==========================================
// BUFFER REBUILD & RANDOM UPTIME
// ==========================================
static void generate_uptime_offset(void)
{
    int dummy;
    unsigned long seed = (unsigned long)&dummy;
    seed ^= (unsigned long)current_uid();
    seed = seed * 1103515245 + 12345;
    g_uptime_offset_sec = 604800 + (seed % 604800);
}

static void rebuild_spoof_buffers(void)
{
    int core;
    g_updating = 1;

    fake_build_prop[0] = '\0';
    my_strlcat(fake_build_prop, "ro.product.brand=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_brand, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.product.model=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_model, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.product.device=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_device, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.version.release=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_android_ver, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.fingerprint=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_fingerprint, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.flavor=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_device, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "-user\nro.build.tags=release-keys\nro.build.type=user\nro.build.user=android-build\n", sizeof(fake_build_prop));
    g_build_prop_len = my_strlen(fake_build_prop);

    fake_proc_version[0] = '\0';
    my_strlcat(fake_proc_version, "Linux version ", sizeof(fake_proc_version));
    my_strlcat(fake_proc_version, g_krelease, sizeof(fake_proc_version));
    my_strlcat(fake_proc_version, " (builder@android) (clang version 10.0.7) #1 SMP PREEMPT\n", sizeof(fake_proc_version));
    g_proc_version_len = my_strlen(fake_proc_version);

    fake_soc_serial[0] = '\0';
    my_strlcat(fake_soc_serial, g_soc_serial, sizeof(fake_soc_serial));
    my_strlcat(fake_soc_serial, "\n", sizeof(fake_soc_serial));
    g_soc_serial_len = my_strlen(fake_soc_serial);

    fake_soc_machine[0] = '\0';
    my_strlcat(fake_soc_machine, g_soc_machine, sizeof(fake_soc_machine));
    my_strlcat(fake_soc_machine, "\n", sizeof(fake_soc_machine));
    g_soc_machine_len = my_strlen(fake_soc_machine);

    fake_soc_id[0] = '\0';
    my_strlcat(fake_soc_id, g_soc_id, sizeof(fake_soc_id));
    my_strlcat(fake_soc_id, "\n", sizeof(fake_soc_id));
    g_soc_id_len = my_strlen(fake_soc_id);

    fake_cpuinfo[0] = '\0';
    for (core = 0; core < 8; core++) {
        char num[2];
        num[0] = (char)('0' + core);
        num[1] = '\0';
        my_strlcat(fake_cpuinfo, "processor\t: ", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, num, sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "\nBogoMIPS\t: 38.40\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU implementer\t: 0x51\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU architecture: 8\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU variant\t: 0xa\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, core < 4 ? "CPU part\t: 0x801\n" : "CPU
