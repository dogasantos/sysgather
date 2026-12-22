/*
 * Unit tests for the format-independent core: string helpers and the three
 * renderers. The collectors read a live Linux system and are exercised by the
 * smoke test in CI instead.
 */
#include <stdio.h>
#include <string.h>

#include "sg.h"

static int failures;

static void check(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) == 0) return;
    printf("FAIL %s\n  want: %s\n  got:  %s\n", name, want, got);
    failures++;
}

static void check_int(const char *name, long got, long want) {
    if (got == want) return;
    printf("FAIL %s: want %ld, got %ld\n", name, want, got);
    failures++;
}

static void test_fields(void) {
    char out[64];
    check("field first", sg_field("a:bb:ccc", 1, ':', out, sizeof out), "a");
    check("field middle", sg_field("a:bb:ccc", 2, ':', out, sizeof out), "bb");
    check("field last", sg_field("a:bb:ccc", 3, ':', out, sizeof out), "ccc");
    check("field empty middle", sg_field("a::c", 2, ':', out, sizeof out), "");
    check("field past end", sg_field("a:b", 9, ':', out, sizeof out), "");
    check("field index zero", sg_field("a:b", 0, ':', out, sizeof out), "");
    check_int("count 3", sg_count_fields("a:b:c", ':'), 3);
    check_int("count 1", sg_count_fields("abc", ':'), 1);
}

static void test_strings(void) {
    char buf[8];
    check_int("copy truncates", (long)sg_copy(buf, sizeof buf, "0123456789"), 10);
    check("copy result", buf, "0123456");
    char nl[] = "line\r\n";
    check("chomp crlf", sg_chomp(nl), "line");
    char sp[] = "  padded  ";
    check("trim", sg_trim(sp), "padded");
}

static void test_json(void) {
    sg_node *root = sg_obj();
    sg_node *env = sg_obj();
    sg_kv(env, "release", "6.1.0");
    sg_node *ports = sg_arr();
    sg_push_str(ports, "tcp 0.0.0.0:22");
    sg_push_str(ports, "needs \"quotes\"");
    sg_set(env, "ports", ports);
    sg_set(root, "environment", env);

    char buf[512];
    FILE *fp = fmemopen(buf, sizeof buf, "w");
    sg_render(root, SG_JSON, fp);
    fclose(fp);
    const char *want =
        "{\n  \"environment\": {\n    \"release\": \"6.1.0\",\n"
        "    \"ports\": [\n      \"tcp 0.0.0.0:22\",\n"
        "      \"needs \\\"quotes\\\"\"\n    ]\n  }\n}\n";
    check("json render", buf, want);
    sg_free(root);
}

static void test_grep(void) {
    sg_node *root = sg_obj();
    sg_node *sec = sg_obj();
    sg_kv(sec, "aslr", "full");
    sg_node *files = sg_arr();
    sg_push_str(files, "/tmp/x");
    sg_set(sec, "world_writable_files", files);
    sg_set(root, "security", sec);

    char buf[256];
    FILE *fp = fmemopen(buf, sizeof buf, "w");
    sg_render(root, SG_GREP, fp);
    fclose(fp);
    check("grep render", buf,
          "security.aslr\tfull\nsecurity.world_writable_files.0\t/tmp/x\n");
    sg_free(root);
}

static void test_text(void) {
    sg_node *root = sg_obj();
    sg_node *sec = sg_obj();
    sg_kv(sec, "aslr", "full");
    sg_node *files = sg_arr();
    sg_push_str(files, "/tmp/x");
    sg_set(sec, "world_writable_files", files);
    sg_set(root, "security", sec);

    char buf[256];
    FILE *fp = fmemopen(buf, sizeof buf, "w");
    sg_render(root, SG_TEXT, fp);
    fclose(fp);
    check("text render", buf,
          "[*] Security\n  + Aslr: full\n  + World writable files\n    - /tmp/x\n");
    sg_free(root);
}

static void test_empty(void) {
    sg_node *obj = sg_obj();
    check_int("empty object", sg_empty(obj), 1);
    sg_kv(obj, "k", "v");
    check_int("non-empty object", sg_empty(obj), 0);
    sg_free(obj);
}

int main(void) {
    test_fields();
    test_strings();
    test_json();
    test_grep();
    test_text();
    test_empty();
    if (failures) { printf("%d test(s) failed\n", failures); return 1; }
    printf("all tests passed\n");
    return 0;
}
