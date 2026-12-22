/*
 * sysgather - service, scheduling and process collector.
 *
 * Reports the init system, cron and systemd schedules, sudoers policy and the
 * running process table. Every source is optional: an unreadable file or a
 * missing directory is skipped and collection continues with what remains.
 * Directory listings are sorted so repeated runs produce the same output.
 */
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sg.h"

/* --- Small helpers ------------------------------------------------------- */

/* Push the schedule lines of a file into arr, each prefixed. Blank lines and
 * lines whose first non-space byte is '#' are dropped. When trim is set the
 * line is stripped of surrounding whitespace before it is stored. */
static void push_sched_lines(sg_node *arr, const char *path, const char *prefix,
                             int trim) {
    char *buf = sg_read_file(path, NULL);
    if (!buf) return;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        sg_chomp(line); /* drop a stray '\r' left by a CRLF file */
        const char *scan = line;
        while (*scan == ' ' || *scan == '\t') scan++;
        if (*scan == '\0' || *scan == '#') continue;
        const char *text = trim ? sg_trim(line) : line;
        if (*text == '\0') continue;
        sg_push_str(arr, "%s%s", prefix, text);
    }
    free(buf);
}

/* True when path is a directory. */
static int is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* True when path is a regular file. */
static int is_regular(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* --- init_system --------------------------------------------------------- */

static void collect_init(sg_node *obj) {
    char comm[256];
    int have_comm = sg_read_line("/proc/1/comm", comm, sizeof comm) == 0;

    if (is_dir("/run/systemd/system"))
        sg_kv(obj, "init_system", "systemd");
    else if (have_comm && strcmp(comm, "systemd") == 0)
        sg_kv(obj, "init_system", "systemd");
    else if (have_comm && comm[0] != '\0')
        sg_kv(obj, "init_system", "%s", comm);
}

/* --- cron ---------------------------------------------------------------- */

/* Append the names of entries in a cron.* run-parts directory, sorted. */
static void push_cron_dir_names(sg_node *arr, const char *dir) {
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort);
    if (n < 0) return;
    for (int i = 0; i < n; i++) {
        const char *name = list[i]->d_name;
        if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0)
            sg_push_str(arr, "%s: %s", dir, name);
        free(list[i]);
    }
    free(list);
}

/* Append schedule lines from every readable regular file in a directory. */
static void push_cron_files(sg_node *arr, const char *dir, const char *who) {
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort);
    if (n < 0) return;
    for (int i = 0; i < n; i++) {
        const char *name = list[i]->d_name;
        if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
            char path[1024];
            snprintf(path, sizeof path, "%s/%s", dir, name);
            if (is_regular(path) && sg_access(path, R_OK) == 0) {
                if (who) {
                    /* User crontab: prefix with the owning user name. */
                    char prefix[320];
                    snprintf(prefix, sizeof prefix, "crontab(%s): ", name);
                    push_sched_lines(arr, path, prefix, 0);
                } else {
                    char prefix[1100];
                    snprintf(prefix, sizeof prefix, "%s: ", path);
                    push_sched_lines(arr, path, prefix, 0);
                }
            }
        }
        free(list[i]);
    }
    free(list);
}

static void collect_cron(sg_node *obj) {
    sg_node *arr = sg_arr();

    if (sg_access("/etc/crontab", R_OK) == 0)
        push_sched_lines(arr, "/etc/crontab", "/etc/crontab: ", 0);

    push_cron_files(arr, "/etc/cron.d", NULL);

    push_cron_dir_names(arr, "/etc/cron.hourly");
    push_cron_dir_names(arr, "/etc/cron.daily");
    push_cron_dir_names(arr, "/etc/cron.weekly");
    push_cron_dir_names(arr, "/etc/cron.monthly");

    /* User crontabs: Debian keeps them under crontabs, RedHat one level up. */
    push_cron_files(arr, "/var/spool/cron/crontabs", "");
    push_cron_files(arr, "/var/spool/cron", "");

    if (sg_empty(arr))
        sg_free(arr);
    else
        sg_set(obj, "cron", arr);
}

/* --- systemd_units ------------------------------------------------------- */

typedef struct {
    char **items;
    size_t len, cap;
} strlist;

static int strlist_has(const strlist *sl, const char *s) {
    for (size_t i = 0; i < sl->len; i++)
        if (strcmp(sl->items[i], s) == 0) return 1;
    return 0;
}

static void strlist_add(strlist *sl, const char *s) {
    if (sl->len == sl->cap) {
        size_t cap = sl->cap ? sl->cap * 2 : 32;
        char **grown = realloc(sl->items, cap * sizeof *grown);
        if (!grown) return;
        sl->items = grown;
        sl->cap = cap;
    }
    char *dup = strdup(s);
    if (!dup) return;
    sl->items[sl->len++] = dup;
}

static void strlist_free(strlist *sl) {
    for (size_t i = 0; i < sl->len; i++) free(sl->items[i]);
    free(sl->items);
    sl->items = NULL;
    sl->len = sl->cap = 0;
}

static int str_cmp(const void *a, const void *b) {
    const char *const *pa = a;
    const char *const *pb = b;
    return strcmp(*pa, *pb);
}

/* True when name ends with suffix. */
static int ends_with(const char *name, const char *suffix) {
    size_t n = strlen(name), s = strlen(suffix);
    return n >= s && strcmp(name + n - s, suffix) == 0;
}

/* Collect unit basenames from a directory into the dedup list. */
static void gather_units(strlist *sl, const char *dir) {
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort);
    if (n < 0) return;
    for (int i = 0; i < n; i++) {
        const char *name = list[i]->d_name;
        if ((ends_with(name, ".service") || ends_with(name, ".timer")) &&
            !strlist_has(sl, name))
            strlist_add(sl, name);
        free(list[i]);
    }
    free(list);
}

static void collect_units(sg_node *obj) {
    strlist sl = {0};
    gather_units(&sl, "/etc/systemd/system");
    gather_units(&sl, "/lib/systemd/system");
    gather_units(&sl, "/usr/lib/systemd/system");

    if (sl.len == 0) {
        strlist_free(&sl);
        return;
    }
    qsort(sl.items, sl.len, sizeof *sl.items, str_cmp);

    sg_node *arr = sg_arr();
    for (size_t i = 0; i < sl.len; i++) {
        if (ends_with(sl.items[i], ".timer"))
            sg_push_str(arr, "%s (timer)", sl.items[i]);
        else
            sg_push_str(arr, "%s", sl.items[i]);
    }
    sg_set(obj, "systemd_units", arr);
    strlist_free(&sl);
}

/* --- sudoers ------------------------------------------------------------- */

/* Append sudoers lines from one file, trimmed and flagged, to arr. */
static void push_sudoers_file(sg_node *arr, const char *path) {
    char *buf = sg_read_file(path, NULL);
    if (!buf) return;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        sg_chomp(line);
        char *text = sg_trim(line);
        if (*text == '\0' || *text == '#') continue;

        const char *nopasswd = strstr(text, "NOPASSWD") ? " [NOPASSWD]" : "";
        const char *all = (strstr(text, "ALL=(ALL") || strstr(text, "ALL = (ALL"))
                              ? " [ALL]"
                              : "";
        sg_push_str(arr, "%s: %s%s%s", path, text, nopasswd, all);
    }
    free(buf);
}

static void collect_sudoers(sg_node *obj) {
    if (sg_access("/etc/sudoers", R_OK) != 0) return;

    sg_node *arr = sg_arr();
    push_sudoers_file(arr, "/etc/sudoers");

    struct dirent **list;
    int n = scandir("/etc/sudoers.d", &list, NULL, alphasort);
    if (n >= 0) {
        for (int i = 0; i < n; i++) {
            const char *name = list[i]->d_name;
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                char path[1024];
                snprintf(path, sizeof path, "/etc/sudoers.d/%s", name);
                if (is_regular(path) && sg_access(path, R_OK) == 0)
                    push_sudoers_file(arr, path);
            }
            free(list[i]);
        }
        free(list);
    }

    if (sg_empty(arr))
        sg_free(arr);
    else
        sg_set(obj, "sudoers", arr);
}

/* --- processes ----------------------------------------------------------- */

static int int_cmp(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

/* 0 when name is all decimal digits (a PID directory under /proc). */
static int is_pid_name(const char *name) {
    if (!*name) return 0;
    for (const char *p = name; *p; p++)
        if (*p < '0' || *p > '9') return 0;
    return 1;
}

static void collect_processes(sg_node *obj) {
    DIR *proc = opendir("/proc");
    if (!proc) return;

    long *pids = NULL;
    size_t len = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(proc)) != NULL) {
        if (!is_pid_name(de->d_name)) continue;
        if (len == cap) {
            size_t ncap = cap ? cap * 2 : 128;
            long *grown = realloc(pids, ncap * sizeof *grown);
            if (!grown) break;
            pids = grown;
            cap = ncap;
        }
        pids[len++] = strtol(de->d_name, NULL, 10);
    }
    closedir(proc);

    if (len == 0) {
        free(pids);
        return;
    }
    qsort(pids, len, sizeof *pids, int_cmp);

    sg_node *arr = sg_arr();
    for (size_t i = 0; i < len; i++) {
        char dir[64];
        snprintf(dir, sizeof dir, "/proc/%ld", pids[i]);

        struct stat st;
        if (stat(dir, &st) != 0) continue; /* process exited during the walk */
        const char *user = sg_user_name(st.st_uid);

        char path[96];
        char comm[256];
        snprintf(path, sizeof path, "%s/comm", dir);
        if (sg_read_line(path, comm, sizeof comm) != 0) comm[0] = '\0';

        /* cmdline holds NUL-separated arguments; join them with spaces. */
        char cmdline[256];
        snprintf(path, sizeof path, "%s/cmdline", dir);
        size_t raw_len = 0;
        char *raw = sg_read_file(path, &raw_len);
        if (raw && raw_len > 0) {
            for (size_t j = 0; j < raw_len; j++)
                if (raw[j] == '\0') raw[j] = ' ';
            raw[raw_len] = '\0';
            char *joined = sg_trim(raw);
            if (*joined == '\0')
                snprintf(cmdline, sizeof cmdline, "[%s]", comm);
            else
                sg_copy(cmdline, sizeof cmdline, joined);
        } else {
            snprintf(cmdline, sizeof cmdline, "[%s]", comm);
        }
        free(raw);

        sg_push_str(arr, "%ld %s %s: %.120s", pids[i], user, comm, cmdline);
    }
    free(pids);

    if (sg_empty(arr))
        sg_free(arr);
    else
        sg_set(obj, "processes", arr);
}

/* --- Entry point --------------------------------------------------------- */

sg_node *collect_services(void) {
    sg_node *obj = sg_obj();
    collect_init(obj);
    collect_cron(obj);
    collect_units(obj);
    collect_sudoers(obj);
    collect_processes(obj);
    return obj;
}
