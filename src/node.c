/*
 * Document tree and the three renderers (text, JSON, grep).
 */
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "sg.h"

struct member {
    char *key;         /* NULL for array elements */
    sg_node *val;
};

struct sg_node {
    sg_kind kind;
    char *text;                /* SG_STRING */
    struct member *items;      /* SG_OBJECT, SG_ARRAY */
    size_t count, cap;
};

static sg_node *node_new(sg_kind kind) {
    sg_node *n = calloc(1, sizeof(*n));
    if (n) n->kind = kind;
    return n;
}

sg_node *sg_obj(void) { return node_new(SG_OBJECT); }
sg_node *sg_arr(void) { return node_new(SG_ARRAY); }

static char *vformat(const char *fmt, va_list ap) {
    va_list copy;
    va_copy(copy, ap);
    int len = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (len < 0) return NULL;
    char *out = malloc((size_t)len + 1);
    if (out) vsnprintf(out, (size_t)len + 1, fmt, ap);
    return out;
}

sg_node *sg_str(const char *fmt, ...) {
    sg_node *n = node_new(SG_STRING);
    if (!n) return NULL;
    va_list ap;
    va_start(ap, fmt);
    n->text = vformat(fmt, ap);
    va_end(ap);
    if (!n->text) { free(n); return NULL; }
    return n;
}

static struct member *append(sg_node *parent, char *key) {
    if (parent->count == parent->cap) {
        size_t cap = parent->cap ? parent->cap * 2 : 8;
        struct member *grown = realloc(parent->items, cap * sizeof(*grown));
        if (!grown) return NULL;
        parent->items = grown;
        parent->cap = cap;
    }
    struct member *m = &parent->items[parent->count++];
    m->key = key;
    m->val = NULL;
    return m;
}

void sg_set(sg_node *object, const char *key, sg_node *val) {
    if (!object || object->kind != SG_OBJECT || !key || !val) {
        sg_free(val);
        return;
    }
    for (size_t i = 0; i < object->count; i++) {
        if (object->items[i].key && strcmp(object->items[i].key, key) == 0) {
            sg_free(object->items[i].val);
            object->items[i].val = val;
            return;
        }
    }
    char *copy = strdup(key);
    struct member *m = copy ? append(object, copy) : NULL;
    if (m) m->val = val;
    else { free(copy); sg_free(val); }
}

void sg_kv(sg_node *object, const char *key, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *text = vformat(fmt, ap);
    va_end(ap);
    if (!text) return;
    sg_node *leaf = node_new(SG_STRING);
    if (!leaf) { free(text); return; }
    leaf->text = text;
    sg_set(object, key, leaf);
}

void sg_push(sg_node *array, sg_node *val) {
    if (!array || array->kind != SG_ARRAY || !val) { sg_free(val); return; }
    struct member *m = append(array, NULL);
    if (m) m->val = val;
    else sg_free(val);
}

void sg_push_str(sg_node *array, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *text = vformat(fmt, ap);
    va_end(ap);
    if (!text) return;
    sg_node *leaf = node_new(SG_STRING);
    if (!leaf) { free(text); return; }
    leaf->text = text;
    sg_push(array, leaf);
}

int sg_empty(const sg_node *node) {
    return !node || (node->kind != SG_STRING && node->count == 0);
}

void sg_free(sg_node *node) {
    if (!node) return;
    for (size_t i = 0; i < node->count; i++) {
        free(node->items[i].key);
        sg_free(node->items[i].val);
    }
    free(node->items);
    free(node->text);
    free(node);
}

/* --- Text renderer ------------------------------------------------------- */

/* Turn a machine key such as "open_ports" into "Open ports" for headings. */
static void pretty(const char *key, char *out, size_t outsz) {
    size_t j = 0;
    for (size_t i = 0; key[i] && j + 1 < outsz; i++) {
        char c = key[i] == '_' ? ' ' : key[i];
        if (j == 0 && c >= 'a' && c <= 'z') c = (char)(c - 32);
        out[j++] = c;
    }
    out[j] = '\0';
}

static void text_value(const sg_node *node, const char *key, int depth, FILE *out);

static void text_member(const struct member *m, int depth, FILE *out) {
    const sg_node *v = m->val;
    char label[128];
    if (m->key) pretty(m->key, label, sizeof(label));

    if (v->kind == SG_STRING) {
        if (depth == 0) fprintf(out, "[*] %s\n", v->text);
        else if (m->key) fprintf(out, "%*s+ %s: %s\n", depth * 2, "", label, v->text);
        else fprintf(out, "%*s- %s\n", depth * 2, "", v->text);
        return;
    }
    if (depth == 0) fprintf(out, "[*] %s\n", m->key ? label : "");
    else if (m->key) fprintf(out, "%*s+ %s\n", depth * 2, "", label);
    text_value(v, m->key, depth + 1, out);
}

static void text_value(const sg_node *node, const char *key, int depth, FILE *out) {
    (void)key;
    for (size_t i = 0; i < node->count; i++)
        text_member(&node->items[i], depth, out);
}

/* --- JSON renderer ------------------------------------------------------- */

static void json_string(const char *s, FILE *out) {
    fputc('"', out);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
            case '"':  fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default:
                if (c < 0x20) fprintf(out, "\\u%04x", c);
                else fputc(c, out);
        }
    }
    fputc('"', out);
}

static void json_value(const sg_node *node, int depth, FILE *out) {
    if (node->kind == SG_STRING) { json_string(node->text, out); return; }
    int object = node->kind == SG_OBJECT;
    if (node->count == 0) { fputs(object ? "{}" : "[]", out); return; }
    fputs(object ? "{\n" : "[\n", out);
    for (size_t i = 0; i < node->count; i++) {
        fprintf(out, "%*s", (depth + 1) * 2, "");
        if (object) { json_string(node->items[i].key, out); fputs(": ", out); }
        json_value(node->items[i].val, depth + 1, out);
        fputs(i + 1 < node->count ? ",\n" : "\n", out);
    }
    fprintf(out, "%*s%c", depth * 2, "", object ? '}' : ']');
}

/* --- Grep renderer ------------------------------------------------------- */

static void grep_value(const sg_node *node, const char *path, FILE *out) {
    if (node->kind == SG_STRING) {
        fprintf(out, "%s\t%s\n", path, node->text);
        return;
    }
    for (size_t i = 0; i < node->count; i++) {
        char child[512];
        if (node->kind == SG_OBJECT)
            snprintf(child, sizeof(child), "%s.%s", path, node->items[i].key);
        else
            snprintf(child, sizeof(child), "%s.%zu", path, i);
        grep_value(node->items[i].val, child, out);
    }
}

void sg_render(const sg_node *root, sg_format fmt, FILE *out) {
    if (!root) return;
    if (fmt == SG_JSON) { json_value(root, 0, out); fputc('\n', out); return; }
    if (fmt == SG_GREP) {
        for (size_t i = 0; i < root->count; i++)
            grep_value(root->items[i].val, root->items[i].key, out);
        return;
    }
    text_value(root, NULL, 0, out);
}
