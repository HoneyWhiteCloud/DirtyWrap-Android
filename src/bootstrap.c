// DWRoot bootstrap: runs as root via dfroot.ko's call_usermodehelper.
// Reads a simple key=value config (written by the Windows tool before running
// the exploit) and launches the SU manager's ksud late-load.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET    0x125d
#define KSUD        "/data/adb/ksud"
#define MODULES_DIR "/data/adb/modules"

/* stage directory: adb/shell layout or app (device-protected storage) layout.
 * Probed at runtime by the presence of dwroot.conf. */
static const char *g_stage = NULL;

static const char *stage_path(const char *name)
{
    static char buf[256];
    snprintf(buf, sizeof(buf), "%s/%s", g_stage, name);
    return buf;
}

struct config {
    char su_manager[128]; // e.g. com.sukisu.nova
    char kmi[32];         // e.g. android15-6.6
    char run_id[24];      // unique per exploit run
    int  soft_reboot;
    int  disable_modules;
    int  allow_shell;
    int  set_ro;
};

static void defaults(struct config *c) {
    strcpy(c->su_manager, "com.sukisu.nova");
    c->kmi[0] = '\0';
    c->run_id[0] = '\0';
    c->soft_reboot = 0;
    c->disable_modules = 0;
    c->allow_shell = 1;
    c->set_ro = 0;
}

static void detect_kmi(char *out, size_t outsz) {
    struct utsname u;
    out[0] = '\0';
    if (uname(&u) != 0) return;
    const char *m = strstr(u.release, "android");
    if (!m) return;
    int andr = atoi(m + 7), maj = 0, min = 0;
    if (sscanf(u.release, "%d.%d", &maj, &min) == 2 && andr > 0)
        snprintf(out, outsz, "android%d-%d.%d", andr, maj, min);
}

static int read_config(struct config *c) {
    defaults(c);
    if (!g_stage) return -1;
    int fd = open(stage_path("dwroot.conf"), O_RDONLY);
    if (fd < 0) return -1;
    char buf[2048];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *key = line, *val = eq + 1;
        if (!strcmp(key, "su_manager"))
            snprintf(c->su_manager, sizeof(c->su_manager), "%s", val);
        else if (!strcmp(key, "kmi"))
            snprintf(c->kmi, sizeof(c->kmi), "%s", val);
        else if (!strcmp(key, "soft_reboot"))
            c->soft_reboot = !strcmp(val, "1");
        else if (!strcmp(key, "disable_modules"))
            c->disable_modules = !strcmp(val, "1");
        else if (!strcmp(key, "allow_shell"))
            c->allow_shell = !strcmp(val, "1");
        else if (!strcmp(key, "set_ro"))
            c->set_ro = !strcmp(val, "1");
        else if (!strcmp(key, "run_id"))
            snprintf(c->run_id, sizeof(c->run_id), "%s", val);
    }
    if (strlen(c->run_id) != 8)
        return -1;
    for (size_t i = 0; i < 8; i++) {
        if (!((c->run_id[i] >= '0' && c->run_id[i] <= '9') ||
              (c->run_id[i] >= 'a' && c->run_id[i] <= 'f') ||
              (c->run_id[i] >= 'A' && c->run_id[i] <= 'F')))
            return -1;
    }
    if (c->kmi[0] == '\0')
        detect_kmi(c->kmi, sizeof(c->kmi));
    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1; /* Oplus-specific partition */
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    int failures = 0;
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            failures++;
            continue;
        }

        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISBLK(st.st_mode)) {
            failures++;
        } else {
            int on = 1;
            if (ioctl(fd, BLKROSET, &on) != 0)
                failures++;
        }
        close(fd);
    }

    closedir(dir);
    return failures ? -1 : 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd < 0)
                _exit(126);
            size_t left = strlen(ctx);
            const char *p = ctx;
            while (left) {
                ssize_t n = write(fd, p, left);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    close(fd);
                    _exit(126);
                }
                if (n == 0) {
                    close(fd);
                    _exit(126);
                }
                p += n;
                left -= n;
            }
            close(fd);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd < 0)
        return -1;
    close(fd);
    return 0;
}

/* persistent log - unlike /dev markers this survives soft-reboot */
static void blog(const char *msg)
{
    int fd = open("/dev/dfblog", O_CREAT | O_WRONLY | O_APPEND, 0666);
    if (fd < 0) return;
    write(fd, msg, strlen(msg));
    write(fd, "\n", 1);
    close(fd);
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir)
        return -1;

    int failures = 0;
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char path[256];
        snprintf(path, sizeof(path), MODULES_DIR "/%s/disable", ent->d_name);
        if (touch(path) != 0)
            failures++;
    }
    closedir(dir);
    return failures ? -1 : 0;
}

static void critical_failure(const struct config *cfg, const char *msg)
{
    char marker[64];
    snprintf(marker, sizeof(marker), "/dev/dwfail%s", cfg->run_id);
    touch(marker);
    blog(msg);
}

int main(void)
{
    static const char *const candidates[] = {
        "/data/local/tmp/dwroot",
        "/data/user_de/0/dw.root",
    };
    for (size_t i = 0; i < sizeof(candidates)/sizeof(candidates[0]); i++) {
        char p[192];
        snprintf(p, sizeof(p), "%s/dwroot.conf", candidates[i]);
        if (access(p, F_OK) == 0) { g_stage = candidates[i]; break; }
    }
    touch("/dev/dfm1");
    blog("bootstrap: start");
    struct config cfg;
    if (read_config(&cfg) != 0) {
        touch("/dev/dfme0");
        blog("bootstrap: config read FAILED");
        return 1;
    }
    blog("bootstrap: config ok");

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (cfg.set_ro && set_partitions_ro())
        touch("/dev/dfmw1");

    if (cfg.disable_modules) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            critical_failure(&cfg, "bootstrap: disable_modules FAILED");
            return 1;
        }
    }

    touch("/dev/dfm5");
    blog("bootstrap: late-load starting");

    char *late_load_argv[16];
    int i = 0;
    late_load_argv[i++] = (char *)stage_path("ksud");
    late_load_argv[i++] = "late-load";
    if (cfg.kmi[0] != '\0') {
        late_load_argv[i++] = "--kmi";
        late_load_argv[i++] = cfg.kmi;
    }
    if (cfg.allow_shell)
        late_load_argv[i++] = "--allow-shell";
    late_load_argv[i++] = "--package-name";
    late_load_argv[i++] = cfg.su_manager;
    late_load_argv[i] = NULL;

    int ll_rc = -1;
    if (access(stage_path("ksud"), X_OK) == 0) {
        ll_rc = run_ctx(NULL, late_load_argv);
    } else {
        blog("bootstrap: ksud missing, skip late-load");
    }
    if (ll_rc == 0) {
        touch("/dev/dfm6");
        char ksu_done[64];
        snprintf(ksu_done, sizeof(ksu_done), "/dev/dwksu%s", cfg.run_id);
        touch(ksu_done);
        blog("bootstrap: late-load OK");
        /* post-late-load hook: su is now available; root.sh uses it to
         * install manager APKs and run any other root customization. */
        if (0 && access(stage_path("root.sh"), F_OK) == 0) {
            touch("/dev/rootsh_seen");
            int r = run_ctx("u:r:ksu:s0", (char *[]){ "/system/bin/sh", (char *)stage_path("root.sh"), NULL });
            char b[64];
            snprintf(b, sizeof(b), "bootstrap: root.sh exit=%d", r);
            blog(b);
            touch("/dev/dfmr");
        }
        if (cfg.soft_reboot) {
            while (late_load_running()) sleep(1);
            run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    } else {
        /* Non-fatal: SELinux is already permissive from the LKM; KernelSU is optional. */
        blog("bootstrap: PARTIAL root done; optional ksud late-load FAILED/SKIPPED");
    }

    char done[64];
    snprintf(done, sizeof(done), "/dev/dwdone%s", cfg.run_id);
    touch(done);
    return 0;
}
