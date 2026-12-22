/*
 * sysgather - user collector.
 *
 * Reports the effective user, group membership and locally readable
 * credential sources for an authorized post-access host review. The module
 * returns a node tree and leaves all output formatting to the renderer.
 */
#include "sg.h"

#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Longest relative path probed under $HOME, used to size the join buffer. */
#define SG_REL_MAX 64

/* Join home and a relative path into out. Returns out. */
static char *sg_home_join(char *out, size_t outsz, const char *home,
                          const char *rel) {
    snprintf(out, outsz, "%s/%s", home, rel);
    return out;
}

/* Resolve the effective user's home directory. Prefer the passwd entry and
 * fall back to $HOME. Returns NULL when neither source yields a path. */
static const char *sg_home_dir(void) {
    struct passwd *pw = getpwuid(geteuid());
    if (pw && pw->pw_dir && pw->pw_dir[0]) return pw->pw_dir;
    const char *env = getenv("HOME");
    if (env && env[0]) return env;
    return NULL;
}

/* True when s contains any needle in the list. */
static int sg_contains_any(const char *s, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (strstr(s, list[i])) return 1;
    return 0;
}

/* Build the "current" object: identity plus supplementary group names. */
static sg_node *collect_current(void) {
    sg_node *cur = sg_obj();
    unsigned int euid = (unsigned int)geteuid();
    unsigned int egid = (unsigned int)getegid();

    struct passwd *pw = getpwuid((uid_t)euid);
    if (pw) {
        sg_kv(cur, "name", "%s", pw->pw_name ? pw->pw_name : "");
        sg_kv(cur, "uid", "%u", euid);
        sg_kv(cur, "gid", "%u", egid);
        sg_kv(cur, "home", "%s", pw->pw_dir ? pw->pw_dir : "");
        sg_kv(cur, "shell", "%s", pw->pw_shell ? pw->pw_shell : "");
    } else {
        /* getpwuid returned nothing: emit just the numeric identity. */
        sg_kv(cur, "uid", "%u", euid);
        sg_kv(cur, "gid", "%u", egid);
    }

    int ngroups = getgroups(0, NULL);
    if (ngroups > 0) {
        gid_t *gids = malloc((size_t)ngroups * sizeof(*gids));
        if (gids) {
            int got = getgroups(ngroups, gids);
            if (got > 0) {
                sg_node *groups = sg_arr();
                for (int i = 0; i < got; i++)
                    sg_push_str(groups, "%s", sg_group_name((unsigned int)gids[i]));
                if (!sg_empty(groups))
                    sg_set(cur, "groups", groups);
                else
                    sg_free(groups);
            }
            free(gids);
        }
    }
    return cur;
}

/* Walk an array of "\n"-delimited lines in buf, calling fn on each. */
static void sg_for_each_line(char *buf, void (*fn)(char *line, void *ctx),
                             void *ctx) {
    char *save = buf;
    for (char *p = buf;; p++) {
        if (*p == '\n' || *p == '\0') {
            int end = (*p == '\0');
            *p = '\0';
            if (save[0]) fn(save, ctx);
            if (end) break;
            save = p + 1;
        }
    }
}

/* Append shadow hashes to the array passed as ctx. */
static void shadow_line(char *line, void *ctx) {
    sg_node *arr = ctx;
    char user[128], field[512];
    sg_field(line, 1, ':', user, sizeof(user));
    sg_field(line, 2, ':', field, sizeof(field));
    if (field[0] != '$') return; /* only lines carrying a real hash */
    sg_push_str(arr, "%s:%s", user, field);
}

/* Filter context for history scanning. */
struct hist_ctx {
    sg_node *arr;
    const char *const *inc;
    size_t ninc;
    const char *const *exc;
    size_t nexc;
};

static void hist_line(char *line, void *ctx) {
    struct hist_ctx *h = ctx;
    if (!sg_contains_any(line, h->inc, h->ninc)) return;
    if (sg_contains_any(line, h->exc, h->nexc)) return;
    sg_push_str(h->arr, "%s", line);
}

/* Scan a history file under home and attach matches under key when any. */
static void collect_history(sg_node *root, const char *home, const char *rel,
                            const char *key, const char *const *inc,
                            size_t ninc, const char *const *exc, size_t nexc) {
    char path[SG_REL_MAX + 4096];
    sg_home_join(path, sizeof(path), home, rel);
    char *buf = sg_read_file(path, NULL);
    if (!buf) return; /* unreadable: omit the key */
    sg_node *arr = sg_arr();
    struct hist_ctx h = { arr, inc, ninc, exc, nexc };
    sg_for_each_line(buf, hist_line, &h);
    free(buf);
    if (!sg_empty(arr))
        sg_set(root, key, arr);
    else
        sg_free(arr);
}

sg_node *collect_user(void) {
    sg_node *root = sg_obj();

    sg_set(root, "current", collect_current());

    /* Shadow readability and, when readable, the hashed accounts. */
    int shadow_ok = sg_access("/etc/shadow", R_OK) == 0;
    sg_kv(root, "shadow_readable", "%s", shadow_ok ? "yes" : "no");
    if (shadow_ok) {
        char *buf = sg_read_file("/etc/shadow", NULL);
        if (buf) {
            sg_node *arr = sg_arr();
            sg_for_each_line(buf, shadow_line, arr);
            free(buf);
            if (!sg_empty(arr))
                sg_set(root, "shadow_hashes", arr);
            else
                sg_free(arr);
        }
    }

    const char *home = sg_home_dir();
    if (home) {
        static const char *const bash_inc[] = {
            "ssh", "scp", "ftp", "mysql", "psql", "curl", "wget",
            "http_proxy", "user", "password", "passwd", "token", "secret",
            "aws", "kubectl", "docker", "kinit", "htpasswd", "sudo", "su ",
            ".key", ".crt", ".pem"
        };
        static const char *const bash_exc[] = {
            "apt", "rpm", "dpkg", "emerge", "yum", "dnf", "install",
            "remove", "man "
        };
        collect_history(root, home, ".bash_history", "bash_history",
                        bash_inc, sizeof(bash_inc) / sizeof(bash_inc[0]),
                        bash_exc, sizeof(bash_exc) / sizeof(bash_exc[0]));

        static const char *const my_inc[] = {
            "create", "insert", "update", "grant", "pass", "password",
            "user", "account", "secret", "identified by"
        };
        static const char *const my_exc[] = { "delete", "drop" };
        collect_history(root, home, ".mysql_history", "mysql_history",
                        my_inc, sizeof(my_inc) / sizeof(my_inc[0]),
                        my_exc, sizeof(my_exc) / sizeof(my_exc[0]));

        static const char *const cred_rel[] = {
            ".aws/credentials", ".aws/config", ".kube/config",
            ".docker/config.json", ".git-credentials", ".netrc",
            ".ssh/config", ".ssh/id_rsa", ".pgpass", ".my.cnf", ".npmrc",
            ".s3cfg", ".boto", ".config/gcloud/credentials.db",
            ".config/rclone/rclone.conf", ".bash_profile", ".bashrc"
        };
        sg_node *creds = sg_arr();
        char path[SG_REL_MAX + 4096];
        for (size_t i = 0; i < sizeof(cred_rel) / sizeof(cred_rel[0]); i++) {
            sg_home_join(path, sizeof(path), home, cred_rel[i]);
            if (sg_access(path, F_OK) != 0) continue;
            if (sg_access(path, R_OK) == 0)
                sg_push_str(creds, "%s (readable)", path);
            else
                sg_push_str(creds, "%s", path);
        }
        if (!sg_empty(creds))
            sg_set(root, "credential_files", creds);
        else
            sg_free(creds);
    }

    return root;
}
