#define _GNU_SOURCE
#define DW_LOG_IMPL 1
#include "dw_log.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

static int log_fd = -1;
static char log_path[PATH_MAX];
static int log_line_start = 1;
static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;

static void write_all_fd(int fd, const char *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        done += (size_t)n;
    }
}

static void format_log_ts(char *out, size_t outsz) {
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    char base[32];
    strftime(base, sizeof(base), "%Y-%m-%d %H:%M:%S", &tm);
    snprintf(out, outsz, "[%s.%03ld] ", base, (long)(tv.tv_usec / 1000));
}

/* Caller holds log_mutex. Prefix each line in the log file with a timestamp;
 * the console output is never altered. */
static void log_write_locked(const char *buf, size_t len) {
    if (log_fd < 0 || !buf || len == 0) return;
    size_t i = 0;
    while (i < len) {
        if (log_line_start) {
            char ts[64];
            format_log_ts(ts, sizeof(ts));
            write_all_fd(log_fd, ts, strlen(ts));
            log_line_start = 0;
        }
        size_t j = i;
        while (j < len && buf[j] != '\n') j++;
        if (j > i) write_all_fd(log_fd, buf + i, j - i);
        if (j < len) {
            write_all_fd(log_fd, "\n", 1);
            log_line_start = 1;
            j++;
        }
        i = j;
    }
}

struct dw_kallsyms_info {
    int available;
    int splice_to_socket;
    int kallsyms_lookup_name;
    int selinux_state;
    int register_kprobe;
    int module_layout;
    int oplus_exe_block_ret_handler;
    int oplus_root_check_post_handler;
    int task_defex_enforce;
    int task_defex_user_exec;
    int crc_symbols;
};

static struct dw_kallsyms_info g_ks;

static int read_text_file(const char *path, char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n < 0) { out[0] = '\0'; return -1; }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                     out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
    return 0;
}

static int read_prop(const char *name, char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    out[0] = '\0';
#if defined(__ANDROID__)
    char v[PROP_VALUE_MAX] = {0};
    int n = __system_property_get(name, v);
    if (n <= 0) return -1;
    snprintf(out, cap, "%s", v);
    return 0;
#else
    (void)name;
    return -1;
#endif
}

static int file_exists(const char *path) {
    return access(path, F_OK) == 0;
}

static void get_status_value(const char *status, const char *key,
                             char *out, size_t cap) {
    if (cap) out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = status;
    while (p && *p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len > klen && !strncmp(p, key, klen) && p[klen] == ':') {
            const char *v = p + klen + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = len - (size_t)(v - p);
            while (vlen && (v[vlen - 1] == '\r' || v[vlen - 1] == ' ' ||
                            v[vlen - 1] == '\t')) vlen--;
            if (vlen >= cap) vlen = cap ? cap - 1 : 0;
            if (cap) {
                memcpy(out, v, vlen);
                out[vlen] = '\0';
            }
            return;
        }
        if (!e) break;
        p = e + 1;
    }
}

static void scan_kallsyms(struct dw_kallsyms_info *ki) {
    memset(ki, 0, sizeof(*ki));
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) return;
    ki->available = 1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        char *last = strrchr(line, ' ');
        if (!last) continue;
        char *name = last + 1;
        if (name[0] == '[') {
            *last = '\0';
            last = strrchr(line, ' ');
            if (!last) continue;
            name = last + 1;
        }
        if (!strcmp(name, "splice_to_socket")) ki->splice_to_socket = 1;
        else if (!strcmp(name, "kallsyms_lookup_name")) ki->kallsyms_lookup_name = 1;
        else if (!strcmp(name, "selinux_state")) ki->selinux_state = 1;
        else if (!strcmp(name, "register_kprobe")) ki->register_kprobe = 1;
        else if (!strcmp(name, "module_layout")) ki->module_layout = 1;
        else if (!strcmp(name, "oplus_exe_block_ret_handler")) ki->oplus_exe_block_ret_handler = 1;
        else if (!strcmp(name, "oplus_root_check_post_handler")) ki->oplus_root_check_post_handler = 1;
        else if (!strcmp(name, "task_defex_enforce")) ki->task_defex_enforce = 1;
        else if (!strcmp(name, "task_defex_user_exec")) ki->task_defex_user_exec = 1;
        if (!strncmp(name, "__crc_", 6)) ki->crc_symbols = 1;
    }
    fclose(f);
}

static void log_linef_locked(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n > sizeof(buf) - 2) n = (int)(sizeof(buf) - 2);
    if (n == 0 || buf[n - 1] != '\n') buf[n++] = '\n';
    log_write_locked(buf, (size_t)n);
}

static void log_prop_locked(const char *label, const char *prop) {
    char v[256];
    if (read_prop(prop, v, sizeof(v)) != 0 || !v[0])
        log_linef_locked("%s: (unset)", label);
    else
        log_linef_locked("%s: %s", label, v);
}

static void log_path_locked(const char *path) {
    log_linef_locked("path %s: %s", path, file_exists(path) ? "present" : "missing");
}

static void log_header_locked(int argc, char **argv) {
    char ts[64];
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %z", &tm);
    const char *head = "===== DirtyWrap log =====\n";
    log_write_locked(head, strlen(head));
    log_linef_locked("started: %s", ts);
    log_linef_locked("pid: %ld ppid: %ld", (long)getpid(), (long)getppid());
    if (argv && argv[0]) log_linef_locked("argv0: %s", argv[0]);
    log_write_locked("argv:", 5);
    if (argv) {
        for (int i = 1; i < argc; i++) {
            log_write_locked(" ", 1);
            log_write_locked(argv[i], strlen(argv[i]));
        }
    }
    log_write_locked("\n", 1);

    const char *devhead = "===== device info =====\n";
    log_write_locked(devhead, strlen(devhead));
    struct utsname u;
    int have_uname = (uname(&u) == 0);
    if (have_uname) {
        log_linef_locked("uname: %s %s %s %s %s", u.sysname, u.nodename,
                         u.release, u.version, u.machine);
        log_linef_locked("kernel_release: %s", u.release);
        log_linef_locked("kernel_version: %s", u.version);
        log_linef_locked("machine: %s", u.machine);
    } else {
        log_linef_locked("uname: (failed: %s)", strerror(errno));
    }
    log_linef_locked("uid: %ld euid: %ld gid: %ld egid: %ld",
                     (long)getuid(), (long)geteuid(), (long)getgid(), (long)getegid());
    log_linef_locked("page_size: %ld", sysconf(_SC_PAGESIZE));
    log_linef_locked("cpus_online: %ld", sysconf(_SC_NPROCESSORS_ONLN));

    log_prop_locked("android_release", "ro.build.version.release");
    log_prop_locked("android_sdk", "ro.build.version.sdk");
    log_prop_locked("android_codename", "ro.build.version.release_or_codename");
    log_prop_locked("security_patch", "ro.build.version.security_patch");
    log_prop_locked("build_incremental", "ro.build.version.incremental");
    log_prop_locked("build_fingerprint", "ro.build.fingerprint");
    log_prop_locked("build_display_id", "ro.build.display.id");
    log_prop_locked("build_type", "ro.build.type");
    log_prop_locked("build_tags", "ro.build.tags");
    log_prop_locked("vendor_release", "ro.vendor.build.version.release");
    log_prop_locked("vendor_sdk", "ro.vendor.build.version.sdk");
    log_prop_locked("vendor_incremental", "ro.vendor.build.version.incremental");
    log_prop_locked("vendor_fingerprint", "ro.vendor.build.fingerprint");
    log_prop_locked("product_brand", "ro.product.brand");
    log_prop_locked("product_manufacturer", "ro.product.manufacturer");
    log_prop_locked("product_model", "ro.product.model");
    log_prop_locked("product_device", "ro.product.device");
    log_prop_locked("product_name", "ro.product.name");
    log_prop_locked("product_board", "ro.product.board");
    log_prop_locked("product_abi", "ro.product.cpu.abi");
    log_prop_locked("product_abilist", "ro.product.cpu.abilist");
    log_prop_locked("first_api_level", "ro.product.first_api_level");
    log_prop_locked("boot_hardware", "ro.boot.hardware");
    log_prop_locked("hardware", "ro.hardware");
    log_prop_locked("soc_manufacturer", "ro.soc.manufacturer");
    log_prop_locked("soc_model", "ro.soc.model");
    log_prop_locked("verified_boot_state", "ro.boot.verifiedbootstate");
    log_prop_locked("verity_mode", "ro.boot.veritymode");
    log_prop_locked("flash_locked", "ro.boot.flash.locked");
    log_prop_locked("boot_selinux", "ro.boot.selinux");
    log_prop_locked("kernel_property", "ro.kernel.version");
    log_prop_locked("debuggable", "ro.debuggable");
    log_prop_locked("secure", "ro.secure");
    log_prop_locked("adb_secure", "ro.adb.secure");
    log_prop_locked("log_tag", "persist.log.tag");
    log_prop_locked("logd_size", "ro.logd.size");
    log_prop_locked("qemu", "ro.kernel.qemu");

    char selctx[256];
    if (read_text_file("/proc/self/attr/current", selctx, sizeof(selctx)) == 0)
        log_linef_locked("selinux_context: %s", selctx);
    else
        log_linef_locked("selinux_context: (unavailable)");
    char enf[32];
    if (read_text_file("/sys/fs/selinux/enforce", enf, sizeof(enf)) == 0)
        log_linef_locked("selinux_enforce: %s (%s)", enf,
                         enf[0] == '0' ? "Permissive" :
                         enf[0] == '1' ? "Enforcing" : "unknown");
    else
        log_linef_locked("selinux_enforce: (unavailable)");
    char pol[32];
    if (read_text_file("/sys/fs/selinux/policyvers", pol, sizeof(pol)) == 0)
        log_linef_locked("selinux_policyvers: %s", pol);
    else
        log_linef_locked("selinux_policyvers: (unavailable)");

    char status[8192];
    if (read_text_file("/proc/self/status", status, sizeof(status)) == 0) {
        char v[128];
        get_status_value(status, "Seccomp", v, sizeof(v));
        log_linef_locked("seccomp: %s", v[0] ? v : "(unavailable)");
        get_status_value(status, "CapEff", v, sizeof(v));
        log_linef_locked("cap_eff: %s", v[0] ? v : "(unavailable)");
        get_status_value(status, "NoNewPrivs", v, sizeof(v));
        log_linef_locked("no_new_privs: %s", v[0] ? v : "(unavailable)");
        get_status_value(status, "Threads", v, sizeof(v));
        log_linef_locked("threads: %s", v[0] ? v : "(unavailable)");
    }

    char rel[64] = {0};
    if (read_prop("ro.build.version.release", rel, sizeof(rel)) != 0 || !rel[0])
        (void)read_prop("ro.vendor.build.version.release", rel, sizeof(rel));
    int maj = 0, min = 0, andr = atoi(rel);
    if (have_uname && sscanf(u.release, "%d.%d", &maj, &min) == 2 && andr > 0)
        log_linef_locked("kmi_guess: android%d-%d.%d", andr, maj, min);
    else
        log_linef_locked("kmi_guess: (unknown)");

    if (g_ks.available) {
        log_linef_locked("kallsyms: available");
        log_linef_locked("splice_to_socket: %s", g_ks.splice_to_socket ? "present" : "absent");
        log_linef_locked("route_hint: %s",
                         g_ks.splice_to_socket ? "deterministic" : "race");
        log_linef_locked("kallsyms_lookup_name: %s", g_ks.kallsyms_lookup_name ? "present" : "absent");
        log_linef_locked("selinux_state: %s", g_ks.selinux_state ? "present" : "absent");
        log_linef_locked("register_kprobe: %s", g_ks.register_kprobe ? "present" : "absent");
        log_linef_locked("module_layout: %s", g_ks.module_layout ? "present" : "absent");
        log_linef_locked("kallsyms_crc_symbols: %s", g_ks.crc_symbols ? "present" : "absent");
        log_linef_locked("oplus_exe_block_ret_handler: %s", g_ks.oplus_exe_block_ret_handler ? "present" : "absent");
        log_linef_locked("oplus_root_check_post_handler: %s", g_ks.oplus_root_check_post_handler ? "present" : "absent");
        log_linef_locked("task_defex_enforce: %s", g_ks.task_defex_enforce ? "present" : "absent");
        log_linef_locked("task_defex_user_exec: %s", g_ks.task_defex_user_exec ? "present" : "absent");
    } else {
        log_linef_locked("kallsyms: unavailable");
    }

    char mods[16384];
    if (read_text_file("/proc/modules", mods, sizeof(mods)) == 0) {
        int tls_mod = 0;
        const char *p = mods;
        while (*p) {
            const char *e = strchr(p, '\n');
            size_t len = e ? (size_t)(e - p) : strlen(p);
            if (len >= 4 && !strncmp(p, "tls ", 4)) tls_mod = 1;
            if (!e) break;
            p = e + 1;
        }
        log_linef_locked("tls_in_proc_modules: %s", tls_mod ? "yes" : "no");
    } else {
        log_linef_locked("tls_in_proc_modules: (unavailable)");
    }
    log_path_locked("/proc/net/tls_stat");
    log_path_locked("/proc/config.gz");
    log_path_locked("/sys/kernel/btf/vmlinux");
    log_path_locked("/system/bin/iptables");
    log_path_locked("/system/bin/iptables-restore");
    log_path_locked("/system/bin/ip6tables");
    log_path_locked("/apex/com.android.runtime/bin/crash_dump64");
    log_path_locked("/system/lib64/libc++.so");
    log_path_locked("/system/lib64/libbase.so");
    log_path_locked("/vendor/bin/insmod");
    log_path_locked("/vendor/lib64/libstagefright_aidl_bufferpool2.so");
    log_path_locked("/vendor/lib64/libbinderdebug.so");
    log_path_locked("/vendor/lib64/libstagefrighthw.so");
    log_path_locked("/system/bin/su");
    log_path_locked("/data/adb/ksu");
    log_path_locked("/data/local/tmp/dwroot/bootstrap");
    log_path_locked("/data/local/tmp/dwroot/ksud");

    const char *sep = "===== output =====\n";
    log_write_locked(sep, strlen(sep));
}

static int try_open_log(const char *dir, const char *stamp, int suffix) {
    char path[PATH_MAX];
    int n;
    if (suffix == 0)
        n = snprintf(path, sizeof(path), "%s/dirtywrap_%s.log", dir, stamp);
    else
        n = snprintf(path, sizeof(path), "%s/dirtywrap_%s_%d.log", dir, stamp, suffix);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        strncpy(log_path, path, sizeof(log_path) - 1);
        log_path[sizeof(log_path) - 1] = '\0';
    }
    return fd;
}

void dw_log_init(int argc, char **argv) {
    if (log_fd >= 0) return;

    char exe[PATH_MAX];
    char dir[PATH_MAX];
    ssize_t r = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (r > 0) {
        exe[r] = '\0';
    } else if (argv && argv[0] && argv[0][0]) {
        snprintf(exe, sizeof(exe), "%s", argv[0]);
    } else {
        exe[0] = '\0';
    }

    char *slash = strrchr(exe, '/');
    if (slash && slash != exe) {
        size_t dlen = (size_t)(slash - exe);
        if (dlen >= sizeof(dir)) dlen = sizeof(dir) - 1;
        memcpy(dir, exe, dlen);
        dir[dlen] = '\0';
    } else if (slash == exe) {
        snprintf(dir, sizeof(dir), "/");
    } else if (!getcwd(dir, sizeof(dir))) {
        snprintf(dir, sizeof(dir), ".");
    }

    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tm);

    int fd = -1;
    for (int suffix = 0; suffix <= 99; suffix++) {
        fd = try_open_log(dir, stamp, suffix);
        if (fd >= 0 || errno != EEXIST) break;
    }
    if (fd < 0) {
        fprintf(stderr, "[!] cannot create log file in %s: %s\n", dir, strerror(errno));
        return;
    }
    log_fd = fd;
    log_line_start = 1;
    scan_kallsyms(&g_ks);
    pthread_mutex_lock(&log_mutex);
    log_header_locked(argc, argv);
    pthread_mutex_unlock(&log_mutex);
    fprintf(stderr, "[*] log file: %s\n", log_path);
    {
        char model[256] = {0}, rel[64] = {0}, enf[16] = {0};
        struct utsname u;
        if (read_prop("ro.product.model", model, sizeof(model)) != 0 || !model[0])
            (void)read_prop("ro.product.device", model, sizeof(model));
        if (read_prop("ro.build.version.release", rel, sizeof(rel)) != 0 || !rel[0])
            (void)read_prop("ro.vendor.build.version.release", rel, sizeof(rel));
        (void)read_text_file("/sys/fs/selinux/enforce", enf, sizeof(enf));
        fprintf(stderr, "[*] device: %s / Android %s / %s / uid=%ld / SELinux=%s / route=%s\n",
                model[0] ? model : "unknown", rel[0] ? rel : "unknown",
                uname(&u) == 0 ? u.release : "unknown", (long)getuid(),
                enf[0] == '0' ? "Permissive" : enf[0] == '1' ? "Enforcing" : "unknown",
                g_ks.available ? (g_ks.splice_to_socket ? "deterministic" : "race") : "unknown");
    }
}

void dw_log_close(int exit_code) {
    if (log_fd >= 0) {
        char line[256];
        int n = snprintf(line, sizeof(line), "===== exit code: %d =====\n", exit_code);
        pthread_mutex_lock(&log_mutex);
        if (n > 0) log_write_locked(line, (size_t)n);
        close(log_fd);
        log_fd = -1;
        pthread_mutex_unlock(&log_mutex);
    }
    fflush(stdout);
    fflush(stderr);
}

static int format_message(char **out, char *stack, size_t stacksz,
                          const char *fmt, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(stack, stacksz, fmt, ap);
    if (n < 0) {
        va_end(ap2);
        *out = NULL;
        return -1;
    }
    if ((size_t)n < stacksz) {
        va_end(ap2);
        *out = stack;
        return n;
    }
    char *heap = malloc((size_t)n + 1);
    if (!heap) {
        va_end(ap2);
        *out = stack;
        return (int)(stacksz - 1);
    }
    vsnprintf(heap, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    *out = heap;
    return n;
}

static void log_emit(FILE *stream, const char *buf, size_t len) {
    if (!buf || len == 0) return;
    pthread_mutex_lock(&log_mutex);
    if (stream) {
        fwrite(buf, 1, len, stream);
        fflush(stream);
    }
    log_write_locked(buf, len);
    pthread_mutex_unlock(&log_mutex);
}

int dw_log_printf(const char *fmt, ...) {
    char stack[4096];
    char *buf = NULL;
    va_list ap;
    va_start(ap, fmt);
    int n = format_message(&buf, stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n < 0 || !buf) return -1;
    log_emit(stdout, buf, (size_t)n);
    if (buf != stack) free(buf);
    return n;
}

int dw_log_vfprintf(FILE *stream, const char *fmt, va_list ap) {
    char stack[4096];
    char *buf = NULL;
    int n = format_message(&buf, stack, sizeof(stack), fmt, ap);
    if (n < 0 || !buf) return -1;
    log_emit(stream, buf, (size_t)n);
    if (buf != stack) free(buf);
    return n;
}

int dw_log_fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = dw_log_vfprintf(stream, fmt, ap);
    va_end(ap);
    return n;
}

size_t dw_log_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (!ptr || size == 0 || nmemb == 0) return 0;
    if (nmemb > SIZE_MAX / size) return 0;
    size_t total = size * nmemb;
    log_emit(stream, (const char *)ptr, total);
    return nmemb;
}

int dw_log_puts(const char *s) {
    if (!s) return -1;
    log_emit(stdout, s, strlen(s));
    log_emit(stdout, "\n", 1);
    return 0;
}

int dw_log_fputs(const char *s, FILE *stream) {
    if (!s) return -1;
    log_emit(stream, s, strlen(s));
    return 0;
}

int dw_log_fputc(int c, FILE *stream) {
    char ch = (char)c;
    log_emit(stream, &ch, 1);
    return (unsigned char)c;
}

int dw_log_putchar(int c) {
    return dw_log_fputc(c, stdout);
}

void dw_log_perror(const char *s) {
    int saved = errno;
    char stack[1024];
    char *buf = NULL;
    int n;
    if (s && s[0])
        n = snprintf(stack, sizeof(stack), "%s: %s\n", s, strerror(saved));
    else
        n = snprintf(stack, sizeof(stack), "%s\n", strerror(saved));
    if (n < 0) return;
    buf = stack;
    log_emit(stderr, buf, (size_t)n);
}
