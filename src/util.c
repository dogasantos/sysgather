/*
 * String, file and identity helpers shared by the collectors.
 */
#include <ctype.h>
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sg.h"

size_t sg_copy(char *dst, size_t dstsz, const char *src) {
    size_t len = strlen(src);
    if (dstsz) {
        size_t n = len < dstsz - 1 ? len : dstsz - 1;
        memcpy(dst, src, n);
        dst[n] = '\0';
    }
    return len;
}

char *sg_chomp(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
    return s;
}

char *sg_trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

char *sg_field(const char *line, int index, char delim, char *out, size_t outsz) {
    if (outsz == 0) return out;
    out[0] = '\0';
    if (index < 1) return out;
    int field = 1;
    const char *start = line;
    for (const char *p = line;; p++) {
        if (*p == delim || *p == '\0') {
            if (field == index) {
                size_t len = (size_t)(p - start);
                if (len > outsz - 1) len = outsz - 1;
                memcpy(out, start, len);
                out[len] = '\0';
                return out;
            }
            if (*p == '\0') return out;
            field++;
            start = p + 1;
        }
    }
}

int sg_count_fields(const char *line, char delim) {
    int n = 1;
    for (const char *p = line; *p; p++)
        if (*p == delim) n++;
    return n;
}

char *sg_read_file(const char *path, size_t *len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    size_t cap = 4096, used = 0;
    char *buf = malloc(cap);
    if (!buf) { fclose(fp); return NULL; }
    for (;;) {
        if (used + 4096 + 1 > cap) {
            cap *= 2;
            char *grown = realloc(buf, cap);
            if (!grown) { free(buf); fclose(fp); return NULL; }
            buf = grown;
        }
        size_t got = fread(buf + used, 1, 4096, fp);
        used += got;
        if (got < 4096) break;
    }
    fclose(fp);
    buf[used] = '\0';
    if (len) *len = used;
    return buf;
}

int sg_read_line(const char *path, char *out, size_t outsz) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    int ok = fgets(out, (int)outsz, fp) != NULL;
    fclose(fp);
    if (!ok) { if (outsz) out[0] = '\0'; return -1; }
    sg_chomp(out);
    return 0;
}

int sg_access(const char *path, int mode) {
    return access(path, mode);
}

/* --- Identity cache ------------------------------------------------------ */

struct id_entry {
    unsigned int id;
    char name[64];
    struct id_entry *next;
};

static struct id_entry *user_cache, *group_cache;

static const char *cache_lookup(struct id_entry **head, unsigned int id,
                                const char *resolved) {
    for (struct id_entry *e = *head; e; e = e->next)
        if (e->id == id) return e->name;
    struct id_entry *e = malloc(sizeof(*e));
    if (!e) return resolved;
    e->id = id;
    if (resolved) sg_copy(e->name, sizeof(e->name), resolved);
    else snprintf(e->name, sizeof(e->name), "%u", id);
    e->next = *head;
    *head = e;
    return e->name;
}

const char *sg_user_name(unsigned int uid) {
    struct passwd *pw = getpwuid(uid);
    return cache_lookup(&user_cache, uid, pw ? pw->pw_name : NULL);
}

const char *sg_group_name(unsigned int gid) {
    struct group *gr = getgrgid(gid);
    return cache_lookup(&group_cache, gid, gr ? gr->gr_name : NULL);
}
