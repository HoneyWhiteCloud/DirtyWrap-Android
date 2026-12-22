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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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

static void log_header_locked(int argc, char **argv) {
    char line[4096];
    char ts[64];
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %z", &tm);
    const char *head = "===== DirtyWrap log =====\n";
    log_write_locked(head, strlen(head));
    int n = snprintf(line, sizeof(line), "started: %s\n", ts);
    if (n > 0) log_write_locked(line, (size_t)n);
    n = snprintf(line, sizeof(line), "pid: %ld\n", (long)getpid());
    if (n > 0) log_write_locked(line, (size_t)n);
    if (argv && argv[0]) {
        n = snprintf(line, sizeof(line), "argv0: %s\n", argv[0]);
        if (n > 0) log_write_locked(line, (size_t)n);
    }
    log_write_locked("argv:", 5);
    if (argv) {
        for (int i = 1; i < argc; i++) {
            log_write_locked(" ", 1);
            log_write_locked(argv[i], strlen(argv[i]));
        }
    }
    const char *sep = "\n===== output =====\n";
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
    pthread_mutex_lock(&log_mutex);
    log_header_locked(argc, argv);
    pthread_mutex_unlock(&log_mutex);
    fprintf(stderr, "[*] log file: %s\n", log_path);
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
