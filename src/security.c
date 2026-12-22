/*
 * Security posture collector.
 *
 * Reads a handful of kernel hardening toggles, then walks the filesystem
 * once (via sg_walk) to classify suid/sgid binaries, world-writable paths,
 * capability-carrying files, interesting dotfiles and SSH private keys.
 *
 * The walk visits each entry a single time: every category is decided in the
 * callback. Files are read only after the walk finishes (the nftw callback
 * stats entries, it does not open them), and each path array is sorted so the
 * output is deterministic across runs.
 */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "base64.h"
#include "sg.h"

/* --- Growable list of owned strings -------------------------------------- */

struct strvec {
    char **v;
    size_t n, cap;
};

/* Append owned (already malloc'd) to the vector; takes ownership. */
static void sv_push(struct strvec *s, char *owned) {
    if (!owned) return;
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 16;
        char **grown = realloc(s->v, cap * sizeof(*grown));
        if (!grown) { free(owned); return; }
        s->v = grown;
        s->cap = cap;
    }
    s->v[s->n++] = owned;
}

static void sv_push_copy(struct strvec *s, const char *src) {
    size_t sz = strlen(src) + 1;
    char *dup = malloc(sz);
    if (!dup) return;
    memcpy(dup, src, sz);
    sv_push(s, dup);
}

static void sv_free(struct strvec *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i]);
    free(s->v);
    s->v = NULL;
    s->n = s->cap = 0;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Sort the vector ascending, then move every element into a fresh array node.
 * The vector is emptied; the node is returned for sg_set. */
static sg_node *sv_to_sorted_arr(struct strvec *s) {
    sg_node *arr = sg_arr();
    if (s->n) qsort(s->v, s->n, sizeof(*s->v), cmp_str);
    for (size_t i = 0; i < s->n; i++)
        sg_push_str(arr, "%s", s->v[i]);
    sv_free(s);
    return arr;
}

/* --- Small string helpers ------------------------------------------------ */

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* True when path is under /dev, /proc or /sys. sg_walk prunes these on Linux;
 * the check guards builds without FTW_ACTIONRETVAL. */
static int under_skipped(const char *path) {
    return strncmp(path, "/dev/", 5) == 0 ||
           strncmp(path, "/proc/", 6) == 0 ||
           strncmp(path, "/sys/", 5) == 0;
}

/* GTFOBins-style shells and utilities worth flagging when they carry suid. */
static int is_gtfobins(const char *name) {
    static const char *list[] = {
        "bash", "sh", "find", "vim", "nano", "less", "more", "cp", "mv",
        "awk", "perl", "python", "python3", "env", "nmap", "tar", "cat",
        "chmod", "docker", "tee", "wget", "curl", "make", "git", NULL
    };
    for (int i = 0; list[i]; i++)
        if (strcmp(name, list[i]) == 0) return 1;
    return 0;
}

/* Does path carry the security.capability extended attribute? The getxattr
 * prototype differs across platforms (Linux takes 4 arguments, the BSD/macOS
 * form takes 6); the tool targets Linux and the extra arguments are inert on
 * the systems that require them. */
static int has_capability(const char *path) {
#ifdef __linux__
    return getxattr(path, "security.capability", NULL, 0) >= 0;
#else
    return getxattr(path, "security.capability", NULL, 0, 0, 0) >= 0;
#endif
}

static int is_ssh_key_name(const char *name) {
    return strcmp(name, "id_rsa") == 0 || strcmp(name, "id_dsa") == 0 ||
           strcmp(name, "id_ecdsa") == 0 || strcmp(name, "id_ed25519") == 0;
}

static int is_interesting_name(const char *name) {
    static const char *list[] = {
        ".bash_history", ".mysql_history", ".htpasswd", ".rhosts", ".netrc",
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys",
        "shadow", ".pgpass", NULL
    };
    for (int i = 0; list[i]; i++)
        if (strcmp(name, list[i]) == 0) return 1;
    return strstr(name, "password") != NULL || strstr(name, "secret") != NULL;
}

/* --- Filesystem walk context --------------------------------------------- */

struct sec_ctx {
    struct strvec suid;
    struct strvec wwfiles;
    struct strvec wwdirs;
    struct strvec caps;
    struct strvec interesting;
    struct strvec keypaths;
};

static void classify(const char *path, const struct stat *st, int is_dir,
                     void *ctxp) {
    struct sec_ctx *c = ctxp;
    if (under_skipped(path)) return;

    if (is_dir) {
        /* World-writable without the sticky bit is the risky case; a sticky
         * world-writable dir such as /tmp is expected and stays quiet. */
        if ((st->st_mode & S_IWOTH) && !(st->st_mode & S_ISVTX))
            sv_push_copy(&c->wwdirs, path);
        return;
    }

    /* Everything below concerns regular files only. */
    if (!S_ISREG(st->st_mode)) return;

    const char *name = base_name(path);

    if (st->st_mode & (S_ISUID | S_ISGID)) {
        char line[8192];
        int off = snprintf(line, sizeof(line), "%s (%s:%s %04o)", path,
                           sg_user_name(st->st_uid), sg_group_name(st->st_gid),
                           (unsigned)(st->st_mode & 07777));
        if (off > 0 && (size_t)off < sizeof(line) && is_gtfobins(name))
            snprintf(line + off, sizeof(line) - (size_t)off, " [GTFOBins]");
        sv_push_copy(&c->suid, line);
    }

    if (st->st_mode & S_IWOTH)
        sv_push_copy(&c->wwfiles, path);

    if (has_capability(path))
        sv_push_copy(&c->caps, path);

    if (is_interesting_name(name))
        sv_push_copy(&c->interesting, path);

    if (is_ssh_key_name(name) && st->st_size < 134217728)
        sv_push_copy(&c->keypaths, path);
}

/* --- Simple hardening toggles -------------------------------------------- */

static void collect_aslr(sg_node *obj) {
    char v[64];
    if (sg_read_line("/proc/sys/kernel/randomize_va_space", v, sizeof(v)) != 0)
        return;
    const char *txt = v;
    if (strcmp(v, "0") == 0) txt = "disabled";
    else if (strcmp(v, "1") == 0) txt = "partial";
    else if (strcmp(v, "2") == 0) txt = "full";
    sg_kv(obj, "aslr", "%s", txt);
}

static void collect_suid_dumpable(sg_node *obj) {
    char v[64];
    if (sg_read_line("/proc/sys/fs/suid_dumpable", v, sizeof(v)) != 0)
        return;
    if (strcmp(v, "0") == 0) sg_kv(obj, "suid_dumpable", "%s", "0 (default)");
    else if (strcmp(v, "1") == 0) sg_kv(obj, "suid_dumpable", "%s", "1 (debug)");
    else if (strcmp(v, "2") == 0) sg_kv(obj, "suid_dumpable", "%s", "2 (suidsafe)");
    else sg_kv(obj, "suid_dumpable", "%s", v);
}

static void collect_mmap_min_addr(sg_node *obj) {
    char v[64];
    if (sg_read_line("/proc/sys/vm/mmap_min_addr", v, sizeof(v)) == 0)
        sg_kv(obj, "mmap_min_addr", "%s", sg_trim(v));
}

/* ASCII-armor maps libc low, so its mapping base begins with "00". */
static void collect_ascii_armor(sg_node *obj) {
    char *maps = sg_read_file("/proc/self/maps", NULL);
    if (!maps) return;
    const char *txt = NULL;
    for (char *line = strtok(maps, "\n"); line; line = strtok(NULL, "\n")) {
        if (!strstr(line, "libc")) continue;
        txt = (line[0] == '0' && line[1] == '0') ? "present" : "absent";
        break;
    }
    if (txt) sg_kv(obj, "ascii_armor", "%s", txt);
    free(maps);
}

/* Match tok against one space- or tab-delimited token of line. */
static int line_has_token(const char *line, const char *tok) {
    size_t tlen = strlen(tok);
    for (const char *p = line; *p;) {
        while (*p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if ((size_t)(p - start) == tlen && strncmp(start, tok, tlen) == 0)
            return 1;
    }
    return 0;
}

/* An "nx" token in the cpuinfo flags line means the CPU advertises NX. */
static void collect_nx(sg_node *obj) {
    char *info = sg_read_file("/proc/cpuinfo", NULL);
    if (!info) return;
    const char *txt = "absent";
    for (char *line = strtok(info, "\n"); line; line = strtok(NULL, "\n")) {
        if (strncmp(line, "flags", 5) != 0) continue;
        if (line_has_token(line, "nx")) txt = "present";
        break;
    }
    sg_kv(obj, "nx", "%s", txt);
    free(info);
}

static const char *selinux_mode(void) {
    char *cfg = sg_read_file("/etc/selinux/config", NULL);
    if (!cfg) return "absent";
    const char *mode = "absent";
    for (char *line = strtok(cfg, "\n"); line; line = strtok(NULL, "\n")) {
        char *t = sg_trim(line);
        if (strncmp(t, "SELINUX=", 8) != 0) continue;
        char *val = sg_trim(t + 8);
        if (strcmp(val, "enforcing") == 0) mode = "enforcing";
        else if (strcmp(val, "permissive") == 0) mode = "permissive";
        else if (strcmp(val, "disabled") == 0) mode = "disabled";
        break;
    }
    free(cfg);
    return mode;
}

static void collect_lsm(sg_node *obj) {
    sg_node *lsm = sg_obj();

    sg_kv(lsm, "selinux", "%s", selinux_mode());

    int apparmor = sg_access("/proc/sys/kernel/security/apparmor", F_OK) == 0 ||
                   sg_access("/sys/module/apparmor", F_OK) == 0;
    sg_kv(lsm, "apparmor", "%s", apparmor ? "present" : "absent");

    int grsec = sg_access("/proc/sys/kernel/grsecurity", F_OK) == 0;
    sg_kv(lsm, "grsecurity", "%s", grsec ? "present" : "absent");

    int pax = sg_access("/proc/sys/kernel/pax", F_OK) == 0;
    sg_kv(lsm, "pax", "%s", pax ? "present" : "absent");

    sg_set(obj, "lsm", lsm);
}

/* --- Entry point --------------------------------------------------------- */

sg_node *collect_security(void) {
    sg_node *obj = sg_obj();

    collect_aslr(obj);
    collect_suid_dumpable(obj);
    collect_mmap_min_addr(obj);
    collect_ascii_armor(obj);
    collect_nx(obj);
    collect_lsm(obj);

    struct sec_ctx c;
    memset(&c, 0, sizeof(c));
    sg_walk("/", classify, &c);

    sg_set(obj, "suid_sgid_files", sv_to_sorted_arr(&c.suid));
    sg_set(obj, "world_writable_files", sv_to_sorted_arr(&c.wwfiles));
    sg_set(obj, "world_writable_dirs", sv_to_sorted_arr(&c.wwdirs));
    sg_set(obj, "capability_files", sv_to_sorted_arr(&c.caps));
    sg_set(obj, "interesting_files", sv_to_sorted_arr(&c.interesting));

    /* SSH keys: sort the paths, then read and base64-encode each after the
     * walk. Reading happens here, never inside the nftw callback. */
    sg_node *keys = sg_arr();
    if (c.keypaths.n)
        qsort(c.keypaths.v, c.keypaths.n, sizeof(*c.keypaths.v), cmp_str);
    for (size_t i = 0; i < c.keypaths.n; i++) {
        size_t len = 0;
        char *content = sg_read_file(c.keypaths.v[i], &len);
        if (!content) continue;
        int flen = 0;
        char *enc = base64(content, (int)len, &flen);
        if (enc) {
            sg_push_str(keys, "%s: %s", c.keypaths.v[i], enc);
            free(enc);
        }
        free(content);
    }
    sv_free(&c.keypaths);
    sg_set(obj, "ssh_private_keys", keys);

    return obj;
}
