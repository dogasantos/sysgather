/*
 * Host environment collector: identity, kernel, processor, memory, mounts
 * and build details. Every source is optional; a missing file drops only its
 * own key so the rest of the object still renders.
 */
#include <gnu/libc-version.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "sg.h"

/* Return 1 when needle appears inside haystack. */
static int has_token(const char *haystack, const char *needle) {
    return strstr(haystack, needle) != NULL;
}

/* Detect the container runtime the process is running under. */
static void add_container(sg_node *root) {
    if (sg_access("/.dockerenv", F_OK) == 0) {
        sg_kv(root, "container", "docker");
        return;
    }
    if (sg_access("/run/.containerenv", F_OK) == 0) {
        /* The file exists for Podman and other OCI runtimes. */
        sg_kv(root, "container", "podman");
        return;
    }
    char *cgroup = sg_read_file("/proc/1/cgroup", NULL);
    if (cgroup) {
        const char *names[] = { "docker", "lxc", "kubepods" };
        const char *found = NULL;
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            if (has_token(cgroup, names[i])) { found = names[i]; break; }
        }
        sg_kv(root, "container", "%s", found ? found : "none");
        free(cgroup);
        return;
    }
    sg_kv(root, "container", "none");
}

/* Strip a single pair of surrounding double quotes in place. */
static char *unquote(char *s) {
    size_t n = strlen(s);
    if (n >= 2 && s[0] == '"' && s[n - 1] == '"') {
        s[n - 1] = '\0';
        return s + 1;
    }
    return s;
}

/* Resolve the distribution name from os-release or a release file fallback. */
static void add_distro(sg_node *root) {
    char *os = sg_read_file("/etc/os-release", NULL);
    if (os) {
        for (char *line = os; line && *line;) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
                char *val = unquote(sg_trim(line + 12));
                if (*val) sg_kv(root, "distro", "%s", val);
                free(os);
                return;
            }
            line = nl ? nl + 1 : NULL;
        }
        free(os);
    }
    const char *files[] = {
        "/etc/redhat-release", "/etc/debian_version",
        "/etc/slackware-version", "/etc/gentoo-release", "/etc/lsb-release"
    };
    char line[256];
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (sg_read_line(files[i], line, sizeof(line)) == 0) {
            char *val = sg_trim(line);
            if (*val) { sg_kv(root, "distro", "%s", val); return; }
        }
    }
}

/* Kernel identity from uname(2). */
static void add_kernel(sg_node *root) {
    struct utsname info;
    if (uname(&info) != 0) return;
    sg_node *k = sg_obj();
    sg_kv(k, "release", "%s", info.release);
    /* Linux stores the build date inside the version string. */
    sg_kv(k, "build_date", "%s", info.version);
    sg_kv(k, "machine", "%s", info.machine);
    sg_kv(k, "hostname", "%s", info.nodename);
    sg_set(root, "kernel", k);
}

/* Processor model and core count from /proc/cpuinfo. */
static void add_processor(sg_node *root) {
    char *cpuinfo = sg_read_file("/proc/cpuinfo", NULL);
    if (!cpuinfo) return;
    sg_node *p = sg_obj();
    int have_model = 0;
    long cores = 0;
    for (char *line = cpuinfo; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "processor", 9) == 0) cores++;
        if (!have_model && strncmp(line, "model name", 10) == 0) {
            char *colon = strchr(line, ':');
            if (colon) {
                char *val = sg_trim(colon + 1);
                if (*val) { sg_kv(p, "model", "%s", val); have_model = 1; }
            }
        }
        line = nl ? nl + 1 : NULL;
    }
    if (cores > 0) sg_kv(p, "cores", "%ld", cores);
    free(cpuinfo);
    sg_set(root, "processor", p);
}

/* Read MemAvailable (kB) from /proc/meminfo. Returns -1 when absent. */
static long read_mem_available_kb(void) {
    char *meminfo = sg_read_file("/proc/meminfo", NULL);
    if (!meminfo) return -1;
    long kb = -1;
    for (char *line = meminfo; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "MemAvailable:", 13) == 0) {
            char *val = sg_trim(line + 13);
            kb = strtol(val, NULL, 10);
            break;
        }
        line = nl ? nl + 1 : NULL;
    }
    free(meminfo);
    return kb;
}

/* Memory totals and uptime from sysinfo(2), with MemAvailable preferred. */
static void add_memory(sg_node *root) {
    struct sysinfo si;
    if (sysinfo(&si) != 0) return;
    sg_node *m = sg_obj();
    double unit = (double)si.mem_unit;
    sg_kv(m, "total_mb", "%.1f MB", (double)si.totalram * unit / 1048576.0);
    sg_kv(m, "free_mb", "%.1f MB", (double)si.freeram * unit / 1048576.0);

    long avail_kb = read_mem_available_kb();
    if (avail_kb >= 0)
        sg_kv(m, "available_mb", "%.1f MB", (double)avail_kb / 1024.0);

    long up = si.uptime;
    long days = up / 86400;
    long hours = (up % 86400) / 3600;
    long mins = (up % 3600) / 60;
    long secs = up % 60;
    sg_kv(m, "uptime", "%ld days, %02ld:%02ld:%02ld", days, hours, mins, secs);
    sg_set(root, "memory", m);
}

/* First three fields of /proc/loadavg joined with spaces. */
static void add_load_average(sg_node *root) {
    char line[256];
    if (sg_read_line("/proc/loadavg", line, sizeof(line)) != 0) return;
    char a[64], b[64], c[64];
    sg_field(line, 1, ' ', a, sizeof(a));
    sg_field(line, 2, ' ', b, sizeof(b));
    sg_field(line, 3, ' ', c, sizeof(c));
    if (a[0] && b[0] && c[0])
        sg_kv(root, "load_average", "%s %s %s", a, b, c);
}

/* Append any matched option to out (comma-separated). */
static void append_opt(char *out, size_t outsz, const char *opt) {
    if (out[0]) {
        size_t n = strlen(out);
        if (n + 1 < outsz) { out[n] = ','; out[n + 1] = '\0'; }
    }
    size_t n = strlen(out);
    sg_copy(out + n, outsz - n, opt);
}

/* Risky mounts from /proc/mounts: remote filesystems and hardened options. */
static void add_mounts(sg_node *root) {
    char *mounts = sg_read_file("/proc/mounts", NULL);
    if (!mounts) return;
    sg_node *arr = sg_arr();

    const char *remote_types[] = {
        "nfs", "nfs4", "cifs", "smbfs", "sshfs", "fuse.sshfs"
    };
    const char *flags[] = { "nosuid", "nodev", "noexec", "ro" };

    for (char *line = mounts; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        char mountpoint[512], fstype[128], options[512];
        sg_field(line, 2, ' ', mountpoint, sizeof(mountpoint));
        sg_field(line, 3, ' ', fstype, sizeof(fstype));
        sg_field(line, 4, ' ', options, sizeof(options));

        line = nl ? nl + 1 : NULL;
        if (!mountpoint[0]) continue;

        /* Skip pseudo mounts under the kernel's own trees. */
        if (strncmp(mountpoint, "/proc", 5) == 0 ||
            strncmp(mountpoint, "/sys", 4) == 0 ||
            strncmp(mountpoint, "/dev", 4) == 0 ||
            strncmp(mountpoint, "/run", 4) == 0)
            continue;

        const char *matched_type = NULL;
        for (size_t i = 0; i < sizeof(remote_types) / sizeof(remote_types[0]); i++) {
            if (strcmp(fstype, remote_types[i]) == 0) { matched_type = remote_types[i]; break; }
        }

        char matched_opts[128];
        matched_opts[0] = '\0';
        for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
            char field[64];
            int nopts = sg_count_fields(options, ',');
            for (int f = 1; f <= nopts; f++) {
                sg_field(options, f, ',', field, sizeof(field));
                if (strcmp(field, flags[i]) == 0) {
                    append_opt(matched_opts, sizeof(matched_opts), flags[i]);
                    break;
                }
            }
        }

        if (!matched_type && !matched_opts[0]) continue;

        const char *type_label = matched_type ? matched_type : fstype;
        sg_push_str(arr, "%s (%s: %s)", mountpoint, type_label, matched_opts);
    }
    free(mounts);
    sg_set(root, "mounts", arr);
}

/* Kernel limits exposed through sysconf(3). */
static void add_kernel_metrics(sg_node *root) {
    sg_node *k = sg_obj();
    sg_kv(k, "page_size", "%ld", sysconf(_SC_PAGE_SIZE));
    sg_kv(k, "child_max", "%ld", sysconf(_SC_CHILD_MAX));
    sg_kv(k, "open_max", "%ld", sysconf(_SC_OPEN_MAX));
    sg_kv(k, "stream_max", "%ld", sysconf(_SC_STREAM_MAX));
    sg_kv(k, "phys_pages", "%ld", sysconf(_SC_PHYS_PAGES));
    sg_kv(k, "available_phys_pages", "%ld", sysconf(_SC_AVPHYS_PAGES));
    sg_set(root, "kernel_metrics", k);
}

/* C library and compiler the binary was built against. */
static void add_build(sg_node *root) {
    sg_node *b = sg_obj();
    sg_kv(b, "libc_version", "%s", gnu_get_libc_version());
    sg_kv(b, "libc_release", "%s", gnu_get_libc_release());
    sg_kv(b, "compiler", "%s", __VERSION__);
    sg_set(root, "build", b);
}

sg_node *collect_environ(void) {
    sg_node *root = sg_obj();

    sg_kv(root, "host_id", "%08x", (unsigned int)gethostid());
    add_container(root);
    add_distro(root);
    add_kernel(root);
    add_processor(root);
    add_memory(root);
    add_load_average(root);
    add_mounts(root);
    add_kernel_metrics(root);
    add_build(root);

    return root;
}
