#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.9.1");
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

// Baca binary dari userspace tanpa compat_copy_from_user (byte-per-byte)
static long my_copy_from_user_bin(void *dst, const void __user *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const char __user *s = (const char __user *)src;
    size_t i;
    for (i = 0; i < n; i++) {
        char tmp;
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
#define TRACK_CAP 512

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
    if (empty < 0) empty = 0;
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
        my_strlcat(fake_cpuinfo, core < 4 ? "CPU part\t: 0x801\n" : "CPU part\t: 0x800\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU revision\t: 2\n\n", sizeof(fake_cpuinfo));
    }
    my_strlcat(fake_cpuinfo, "Hardware\t: Qualcomm Technologies, Inc ", sizeof(fake_cpuinfo));
    my_strlcat(fake_cpuinfo, g_soc_machine, sizeof(fake_cpuinfo));
    my_strlcat(fake_cpuinfo, "\n", sizeof(fake_cpuinfo));
    g_cpuinfo_len = my_strlen(fake_cpuinfo);

    g_updating = 0;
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
    const char *p = arg_str;
    int idx;
    for (idx = 0; idx < 9; idx++) {
        char *dst; size_t cap; size_t j = 0;
        switch (idx) {
        case 0: dst = g_brand;       cap = sizeof(g_brand);       break;
        case 1: dst = g_model;       cap = sizeof(g_model);       break;
        case 2: dst = g_device;      cap = sizeof(g_device);      break;
        case 3: dst = g_android_ver; cap = sizeof(g_android_ver); break;
        case 4: dst = g_fingerprint; cap = sizeof(g_fingerprint); break;
        case 5: dst = g_krelease;    cap = sizeof(g_krelease);    break;
        case 6: dst = g_soc_serial;  cap = sizeof(g_soc_serial);  break;
        case 7: dst = g_soc_machine; cap = sizeof(g_soc_machine); break;
        default: dst = g_soc_id;     cap = sizeof(g_soc_id);      break;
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
    rebuild_spoof_buffers();
    return 0;
}

static int read_user_path(const char __user *filename, char *kbuf, size_t size)
{
    if (!filename) return 0;
    return compat_strncpy_from_user(kbuf, filename, size) > 0;
}

// ==========================================
// MATCHERS & SUSFS-LIKE HIDING
// ==========================================
static int is_hidden_rom_str(const char *p)
{
    if (is_system_path(p)) {
        if (my_strstr(p, "/addon.d"))    return 1;
        if (my_strstr(p, "/nad-"))       return 1;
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
    return is_hidden_rom_str(p) || is_susfs_hidden_str(p);
}

__attribute__((used)) static int is_hidden_rom_user_path(const char __user *filename)
{
    char kfilename[256];
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return 0;
    return is_hidden_for_app(kfilename);
}

static int is_rom_dirent(const char *name)
{
    if (my_streq(name, "addon.d")) return 1;
    if (my_strncmp(name, "nad-", 4) == 0) return 1;
    if (my_streq(name, "wlfx0recovery")) return 1;
    if (my_streq(name, "custom-livedisplay")) return 1;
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
    }
    return 0;
}

static int is_build_prop_path(const char *p)
{
    if (!my_strend(p, "/build.prop")) return 0;
    return is_system_path(p);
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
        long pos;
        if (copied <= 0) break;
        if (copied > chunk) copied = chunk;
        kbuf[copied] = '\0';

        pos = my_find(kbuf, "adb /dev/usb-ffs/adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "ffs", 3);
            compat_copy_to_user(buf + off + pos + 17, "ffs", 3);
            kbuf[pos] = 'f'; kbuf[pos+1] = 'f'; kbuf[pos+2] = 's';
            kbuf[pos+17] = 'f'; kbuf[pos+18] = 'f'; kbuf[pos+19] = 's';
        }
        pos = my_find(kbuf, "/dev/usb-ffs/adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 13, "ffs", 3);
            kbuf[pos+13] = 'f'; kbuf[pos+14] = 'f'; kbuf[pos+15] = 's';
        }
        pos = my_find(kbuf, "functionfs adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 11, "ffs", 3);
            kbuf[pos+11] = 'f'; kbuf[pos+12] = 'f'; kbuf[pos+13] = 's';
        }
        pos = my_find(kbuf, "release_agent=/sbin/");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 14, "/none/", 6);
            kbuf[pos+15] = 'n'; kbuf[pos+16] = 'o'; kbuf[pos+17] = 'n'; kbuf[pos+18] = 'e';
        }
        pos = my_find(kbuf, "magisk");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "nonexx", 6);
            kbuf[pos]='n'; kbuf[pos+1]='o'; kbuf[pos+2]='n'; kbuf[pos+3]='e'; kbuf[pos+4]='x'; kbuf[pos+5]='x';
        }
        pos = my_find(kbuf, "ksu");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "xyz", 3);
            kbuf[pos]='x'; kbuf[pos+1]='y'; kbuf[pos+2]='z';
        }
        pos = my_find(kbuf, "apatch");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "nonexx", 6);
            kbuf[pos]='n'; kbuf[pos+1]='o'; kbuf[pos+2]='n'; kbuf[pos+3]='e'; kbuf[pos+4]='x'; kbuf[pos+5]='x';
        }
        pos = my_find(kbuf, "susfs");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "nonex", 5);
            kbuf[pos]='n'; kbuf[pos+1]='o'; kbuf[pos+2]='n'; kbuf[pos+3]='e'; kbuf[pos+4]='x';
        }
        if (rem <= 511) break;
        off += 480;
    }
}

// ==========================================
// HOOKS
// ==========================================
static void classify_open(const char *kfilename, int app, void *local_data0_ptr)
{
    int *data0 = (int *)local_data0_ptr;
    *data0 = 0;

    if (app && is_hidden_for_app(kfilename)) {
        *data0 = -2; 
        return;
    }
    if (app && g_block_vendor_camera &&
        (my_streq(kfilename, "/vendor/etc/camera") ||
         my_strstr(kfilename, "/vendor/etc/camera/"))) {
        *data0 = -2;
        return;
    }
    if (app && ((my_strncmp(kfilename, "/proc/", 6) == 0 &&
        (my_strend(kfilename, "/mounts") || my_strend(kfilename, "/mountinfo"))) ||
        my_streq(kfilename, "mounts") || my_streq(kfilename, "mountinfo"))) {
        *data0 = 7; return;
    }
    if (my_streq(kfilename, "/proc/version"))                        *data0 = 2;
    else if (my_streq(kfilename, "/sys/devices/soc0/serial_number")) *data0 = 3;
    else if (my_streq(kfilename, "/sys/devices/soc0/machine"))       *data0 = 4;
    else if (my_streq(kfilename, "/sys/devices/soc0/soc_id"))        *data0 = 5;
    else if (my_streq(kfilename, "/proc/cpuinfo"))                   *data0 = 6;
    else if (my_streq(kfilename, "/proc/uptime"))                    *data0 = 8;
    else if (is_build_prop_path(kfilename))                          *data0 = 1;
    else if (app && my_streq_dir(kfilename, "/data"))                *data0 = 11;
    else if (app && (my_streq_dir(kfilename, "/sdcard") ||
                     my_streq_dir(kfilename, "/storage/emulated/0") ||
                     my_streq_dir(kfilename, "/data/local/tmp")))    *data0 = 12;
    else if (app && (my_streq_dir(kfilename, "/system/bin") ||
                     my_streq_dir(kfilename, "/system/xbin") ||
                     my_streq_dir(kfilename, "/vendor/bin")))       *data0 = 13;
}

__attribute__((used)) static void before_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    const char __user *filename;
    char kfilename[256];
    int app;

    args->local.data0 = 0;
    if (!g_enabled) return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return;

    app = is_uid_app();
    classify_open(kfilename, app, &args->local.data0);

    if ((int)args->local.data0 == -2) {
        args->skip_origin = 1;
        args->ret = -2;
        args->local.data0 = 0;
    }
}

__attribute__((used)) static void after_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    long fd = (long)args->ret;
    int kind = (int)args->local.data0;
    if (fd >= 0 && fd < 1024 && kind != 0) {
        track_add((int)current_uid(), (int)fd, kind);
    }
}

#ifdef __NR_openat2
__attribute__((used)) static void before_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    const char __user *filename;
    char kfilename[256];
    int app;

    args->local.data0 = 0;
    if (!g_enabled) return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return;

    app = is_uid_app();
    classify_open(kfilename, app, &args->local.data0);

    if ((int)args->local.data0 == -2) {
        args->skip_origin = 1;
        args->ret = -2;
        args->local.data0 = 0;
    }
}

__attribute__((used)) static void after_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    after_openat(args, NULL);
}
#endif

static int get_fake_src(int kind, const char **src, size_t *slen)
{
    switch (kind) {
    case 1: *src = fake_build_prop;    *slen = g_build_prop_len;   return 1;
    case 2: *src = fake_proc_version;  *slen = g_proc_version_len; return 1;
    case 3: *src = fake_soc_serial;    *slen = g_soc_serial_len;   return 1;
    case 4: *src = fake_soc_machine;   *slen = g_soc_machine_len;  return 1;
    case 5: *src = fake_soc_id;        *slen = g_soc_id_len;       return 1;
    case 6: *src = fake_cpuinfo;       *slen = g_cpuinfo_len;      return 1;
    default: return 0;
    }
}

__attribute__((used)) static void before_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    struct track_ent *e;
    const char *src;
    size_t slen, count, off, rem;
    char __user *buf;
    int copied;

    if (fd < 0 || fd >= 1024) return;
    e = track_find((int)current_uid(), fd);
    if (!e) return;
    if (!g_enabled || g_updating) { track_remove((int)current_uid(), fd); return; }

    if (e->kind == 7 || e->kind == 8) return;
    if (!get_fake_src(e->kind, &src, &slen)) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    if (!buf || count == 0) return;

    off = e->offset;
    if (off >= slen) {
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    rem = slen - off;
    if (count > rem) count = rem;

    copied = compat_copy_to_user(buf, src + off, count);
    if (copied <= 0) return;

    e->offset = off + (size_t)copied;
    args->skip_origin = 1;
    args->ret = copied;
}

__attribute__((used)) static void after_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    struct track_ent *e;
    long ret;
    char __user *buf;

    if (fd < 0 || fd >= 1024) return;
    e = track_find((int)current_uid(), fd);
    if (!e || !g_enabled) return;

    ret = (long)args->ret;
    if (ret <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);

    if (e->kind == 7) {
        mask_mounts(buf, ret);
        return;
    }

    if (e->kind == 8) {
        char kbuf[64];
        char newbuf[64];
        long copied = compat_strncpy_from_user(kbuf, buf, ret > 63 ? 63 : ret);
        if (copied > 0) {
            kbuf[copied] = '\0';
            long sec = 0, frac = 0;
            int i = 0;
            while (kbuf[i] >= '0' && kbuf[i] <= '9') {
                sec = sec * 10 + (kbuf[i] - '0');
                i++;
            }
            if (kbuf[i] == '.') {
                i++;
                int m = 10;
                while (kbuf[i] >= '0' && kbuf[i] <= '9') {
                    frac = frac * m + (kbuf[i] - '0');
                    m *= 10;
                    i++;
                }
                while (kbuf[i] >= '0' && kbuf[i] <= '9') i++;
            }
            sec += g_uptime_offset_sec;

            char num[32];
            int n = 0;
            if (sec == 0) num[n++] = '0';
            while (sec > 0) {
                num[n++] = '0' + (sec % 10);
                sec /= 10;
            }
            int j = 0;
            while (n > 0) {
                newbuf[j++] = num[--n];
            }
            newbuf[j++] = '.';
            newbuf[j++] = '0' + (frac / 10);
            newbuf[j++] = '0' + (frac % 10);
            while (kbuf[i]) {
                newbuf[j++] = kbuf[i++];
            }
            newbuf[j] = '\0';
            int count = (int)syscall_argn(args, 2);
            if (j > count) j = count;
            compat_copy_to_user(buf, newbuf, j);
            args->ret = j;
        }
    }
}

#ifdef KPM_NR_PREAD
__attribute__((used)) static void before_pread(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    struct track_ent *e;
    const char *src;
    size_t slen, count, pos;
    char __user *buf;
    int copied;

    if (fd < 0 || fd >= 1024) return;
    e = track_find((int)current_uid(), fd);
    if (!e || !g_enabled || g_updating) return;
    if (e->kind == 7 || e->kind == 8) return; 
    if (!get_fake_src(e->kind, &src, &slen)) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    pos   = (size_t)syscall_argn(args, 3);
    if (!buf || count == 0) return;

    if (pos >= slen) {
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    if (count > slen - pos) count = slen - pos;

    copied = compat_copy_to_user(buf, src + pos, count);
    if (copied <= 0) return;

    args->skip_origin = 1;
    args->ret = copied;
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
    struct track_ent *e;
    long in_off = 0;
    long out_off = 0;
    unsigned char hdr[19];
    char name[256];

    if (!g_enabled || g_updating || !is_uid_app()) return;

    ret = (long)args->ret;
    if (ret <= 0) return;

    fd = (int)syscall_argn(args, 0);
    dirp = (char __user *)syscall_argn(args, 1);
    if (!dirp) return;

    e = track_find((int)current_uid(), fd);
    if (e && e->kind >= 11) {
        filter_type = e->kind - 10;
    } else {
        filter_type = 4;
    }

    while (in_off + 19 <= ret) {
        unsigned short reclen;
        size_t namelen;
        int hide;

        if (my_copy_from_user_bin(hdr, dirp + in_off, 19) != 19) break;

        reclen = (unsigned short)(hdr[16] | ((unsigned short)hdr[17] << 8));
        if (reclen < 19 || in_off + (long)reclen > ret) break;

        namelen = reclen - 19;
        if (namelen > 255) namelen = 255;
        if (compat_strncpy_from_user(name, dirp + in_off + 19, namelen) < 0) break;
        name[namelen] = '\0';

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

    if (in_off > 0 && out_off > 0) {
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
    if (!g_enabled || g_uptime_offset_sec == 0) return;
    int clockid = (int)syscall_argn(args, 0);
    if (clockid == 1 || clockid == 7) {
        void __user *user_tp = (void __user *)syscall_argn(args, 1);
        if (user_tp) {
            args->local.data0 = (long)user_tp;
            args->args[1] = (long)&args->local.data1;
        }
    }
}

__attribute__((used)) static void after_clock_gettime(hook_fargs2_t *args, void *udata __attribute__((unused))) 
{
    if (!g_enabled || g_uptime_offset_sec == 0) return;
    void __user *user_tp = (void __user *)args->local.data0;
    if (!user_tp) return;
    int clockid = (int)syscall_argn(args, 0);
    if (clockid == 1 || clockid == 7) {
        long *ktp = (long *)&args->local.data1;
        ktp[0] += g_uptime_offset_sec;
        compat_copy_to_user(user_tp, ktp, sizeof(long) * 2);
    }
}
#endif

#ifdef __NR_clock_gettime64
__attribute__((used)) static void before_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    if (!g_enabled || g_uptime_offset_sec == 0) return;
    int clockid = (int)syscall_argn(args, 0);
    if (clockid == 1 || clockid == 7) {
        void __user *user_tp = (void __user *)syscall_argn(args, 1);
        if (user_tp) {
            args->local.data0 = (long)user_tp;
            args->args[1] = (long)&args->local.data1;
        }
    }
}

__attribute__((used)) static void after_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused))) 
{
    if (!g_enabled || g_uptime_offset_sec == 0) return;
    void __user *user_tp = (void __user *)args->local.data0;
    if (!user_tp) return;
    int clockid = (int)syscall_argn(args, 0);
    if (clockid == 1 || clockid == 7) {
        long *ktp = (long *)&args->local.data1;
        ktp[0] += g_uptime_offset_sec;
        compat_copy_to_user(user_tp, ktp, sizeof(long) * 2);
    }
}
#endif

__attribute__((used)) static void before_close(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    if (fd >= 0 && fd < 1024) {
        track_remove((int)current_uid(), fd);
    }
}

__attribute__((used)) static void after_uname(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    long ret;
    struct my_utsname __user *name;
    char buf[65];
    size_t i, len;

    if (!g_enabled) return;
    ret = (long)args->ret;
    name = (struct my_utsname __user *)syscall_argn(args, 0);
    if (ret != 0 || !name) return;

    if (g_krelease[0]) {
        len = my_strlen(g_krelease);
        if (len > 64) len = 64;
        for (i = 0; i < 65; i++) buf[i] = 0;
        for (i = 0; i < len; i++) buf[i] = g_krelease[i];
        compat_copy_to_user(name->release, buf, sizeof(buf));
    }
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
    if (!g_enabled || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}

#ifdef __NR_faccessat2
__attribute__((used)) static void before_faccessat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!g_enabled || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

#ifdef KPM_NR_FSTATAT
__attribute__((used)) static void before_fstatat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!g_enabled || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

#ifdef __NR_readlinkat
__attribute__((used)) static void before_readlinkat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!g_enabled || !is_uid_app()) return;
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

    if (my_streq(ctl_args, "on"))  { g_enabled = 1; reply_user(out_msg, outlen, "spoof: ON");  return 0; }
    if (my_streq(ctl_args, "off")) { g_enabled = 0; reply_user(out_msg, outlen, "spoof: OFF"); return 0; }

    if (my_streq(ctl_args, "status")) {
        char msg[256];
        msg[0] = '\0';
        my_strlcat(msg, g_enabled ? "ON|" : "OFF|", sizeof(msg));
        my_strlcat(msg, g_brand, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_model, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_soc_machine, sizeof(msg));
        my_strlcat(msg, g_block_vendor_camera ? "|cam=on" : "|cam=off", sizeof(msg));
        my_strlcat(msg, "|uptime=on|pathhide=on", sizeof(msg));
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_streq(ctl_args, "camera-block on"))  { g_block_vendor_camera = 1; reply_user(out_msg, outlen, "OK"); return 0; }
    if (my_streq(ctl_args, "camera-block off")) { g_block_vendor_camera = 0; reply_user(out_msg, outlen, "OK"); return 0; }

    if (my_strncmp(ctl_args, "set|", 4) == 0) {
        if (parse_and_set_profile(ctl_args + 4) == 0) {
            g_enabled = 1;
            reply_user(out_msg, outlen, "OK");
            return 0;
        }
        reply_user(out_msg, outlen, "ERR: bad format");
        return -1;
    }

    reply_user(out_msg, outlen, "ERR: unknown cmd");
    return -1;
}

__attribute__((used)) static long spoof_init(const char *args, const char *event __attribute__((unused)), void *reserved __attribute__((unused)))
{
    generate_uptime_offset();
    rebuild_spoof_buffers();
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
