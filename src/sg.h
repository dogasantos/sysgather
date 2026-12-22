/*
 * sysgather - shared contract for every collector module.
 *
 * A collector builds a tree of sg_node values and returns the root object.
 * main() assembles the roots into one document and renders it once, so the
 * same data prints as indented text, JSON or a grep-friendly flat list.
 *
 * Modules depend only on this header. They never call printf or touch the
 * output format: they return nodes and let the renderer decide the shape.
 */
#ifndef SG_H
#define SG_H

#include <stddef.h>
#include <stdio.h>
#include <sys/stat.h>

/* --- Document tree ------------------------------------------------------- */

typedef enum { SG_OBJECT, SG_ARRAY, SG_STRING } sg_kind;

typedef struct sg_node sg_node;

/* Create nodes. sg_str takes printf-style arguments. All return NULL only on
 * allocation failure; the helpers below tolerate a NULL argument so a module
 * can chain calls without checking each one. */
sg_node *sg_obj(void);
sg_node *sg_arr(void);
sg_node *sg_str(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Attach val under key in an object (key is copied). A later set with the same
 * key replaces the earlier value. */
void sg_set(sg_node *object, const char *key, sg_node *val);

/* Shorthand: sg_set(object, key, sg_str(fmt, ...)). */
void sg_kv(sg_node *object, const char *key, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* Append val to an array. */
void sg_push(sg_node *array, sg_node *val);

/* Append a string built with printf-style arguments to an array. */
void sg_push_str(sg_node *array, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* True when an object or array holds nothing. Lets main() drop empty sections. */
int sg_empty(const sg_node *node);

typedef enum { SG_TEXT, SG_JSON, SG_GREP } sg_format;

/* Render root to out. Top-level keys become sections. */
void sg_render(const sg_node *root, sg_format fmt, FILE *out);

void sg_free(sg_node *node);

/* --- Collectors ---------------------------------------------------------- */

/* Each returns a fresh object with that area's findings, or an empty object
 * when nothing could be read. main() owns and frees the result. */
sg_node *collect_environ(void);
sg_node *collect_network(void);
sg_node *collect_security(void);
sg_node *collect_user(void);
sg_node *collect_services(void);

/* --- String and file helpers --------------------------------------------- */

/* Copy at most dstsz-1 bytes of src into dst and always NUL-terminate.
 * Returns the length it would have written, like snprintf. */
size_t sg_copy(char *dst, size_t dstsz, const char *src);

/* Remove a trailing "\r\n", "\n" or "\r" from s in place. Returns s. */
char *sg_chomp(char *s);

/* Strip leading and trailing ASCII whitespace in place. Returns the first
 * non-space byte inside s. */
char *sg_trim(char *s);

/* Copy field number `index` (1-based) of `line`, split on `delim`, into out.
 * Empty fields count. Returns out, which is "" when the field is absent. */
char *sg_field(const char *line, int index, char delim, char *out, size_t outsz);

/* Number of fields in line when split on delim (always >= 1). */
int sg_count_fields(const char *line, char delim);

/* Read the whole file at path into a malloc'd, NUL-terminated buffer.
 * Returns NULL on error; sets *len to the byte count when len is not NULL. */
char *sg_read_file(const char *path, size_t *len);

/* Read the first line of path into out (newline stripped). Returns 0 on
 * success, -1 when the file cannot be read. */
int sg_read_line(const char *path, char *out, size_t outsz);

/* 0 when path is readable with the given access() mode (R_OK, W_OK, ...). */
int sg_access(const char *path, int mode);

/* --- Identity cache ------------------------------------------------------ */

/* Resolve a uid/gid to a name, falling back to the number as text.
 * Backed by a small cache so a filesystem walk does not reparse passwd. */
const char *sg_user_name(unsigned int uid);
const char *sg_group_name(unsigned int gid);

/* --- Single-pass filesystem walk ----------------------------------------- */

/* Called once per entry under the walked root. is_dir is 1 for directories.
 * The callback must not keep the path pointer past the call. */
typedef void (*sg_walk_fn)(const char *path, const struct stat *st,
                           int is_dir, void *ctx);

/* Walk root depth-first without following symlinks, skipping /proc, /sys and
 * /dev. Returns 0 on success, -1 when the walk could not start. */
int sg_walk(const char *root, sg_walk_fn fn, void *ctx);

#endif /* SG_H */
