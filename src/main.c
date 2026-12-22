/*
 * sysgather - post-access host information gathering for Linux.
 *
 * Each collector is one row in the table below: a flag, a JSON key and the
 * function that gathers that area. main() runs the selected ones, assembles
 * their output into one document and renders it in the chosen format.
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sg.h"

#define SG_VERSION "2.0"

struct collector {
    char flag;
    const char *key;
    const char *help;
    sg_node *(*fn)(void);
};

static const struct collector collectors[] = {
    {'e', "environment", "system, kernel and hardware", collect_environ},
    {'n', "network",     "interfaces, routes and listening ports", collect_network},
    {'s', "security",    "hardening state and risky files", collect_security},
    {'d', "services",    "cron, systemd, sudoers and processes", collect_services},
    {'u', "user",        "current user, history and credentials", collect_user},
};
static const size_t collector_count = sizeof(collectors) / sizeof(collectors[0]);

static void usage(const char *prog, FILE *out) {
    fprintf(out, "sysgather %s - gather host information for review.\n\n", SG_VERSION);
    fprintf(out, "Usage: %s [options] <sections>\n\n", prog);
    fprintf(out, "Sections:\n");
    for (size_t i = 0; i < collector_count; i++)
        fprintf(out, "  -%c    %-12s %s\n", collectors[i].flag,
                collectors[i].key, collectors[i].help);
    fprintf(out, "  -a    all            run every section\n\n");
    fprintf(out, "Options:\n");
    fprintf(out, "  -f, --format FORMAT  text (default), json or grep\n");
    fprintf(out, "  -o, --output FILE    write to FILE instead of stdout\n");
    fprintf(out, "  -h, --help           show this help\n");
    fprintf(out, "  -V, --version        show the version\n");
}

int main(int argc, char *argv[]) {
    int selected[sizeof(collectors) / sizeof(collectors[0])] = {0};
    int any = 0;
    sg_format fmt = SG_TEXT;
    const char *out_path = NULL;

    char optstring[32] = "af:o:hV";
    size_t p = strlen(optstring);
    for (size_t i = 0; i < collector_count && p + 1 < sizeof(optstring); i++)
        optstring[p++] = collectors[i].flag;
    optstring[p] = '\0';

    static const struct option longopts[] = {
        {"format",  required_argument, 0, 'f'},
        {"output",  required_argument, 0, 'o'},
        {"all",     no_argument,       0, 'a'},
        {"help",    no_argument,       0, 'h'},
        {"version", no_argument,       0, 'V'},
        {0, 0, 0, 0},
    };

    int opt;
    while ((opt = getopt_long(argc, argv, optstring, longopts, NULL)) != -1) {
        if (opt == 'h') { usage(argv[0], stdout); return 0; }
        if (opt == 'V') { printf("sysgather %s\n", SG_VERSION); return 0; }
        if (opt == 'a') { for (size_t i = 0; i < collector_count; i++) selected[i] = 1; any = 1; continue; }
        if (opt == 'f') {
            if (!strcmp(optarg, "text")) fmt = SG_TEXT;
            else if (!strcmp(optarg, "json")) fmt = SG_JSON;
            else if (!strcmp(optarg, "grep")) fmt = SG_GREP;
            else { fprintf(stderr, "unknown format: %s\n", optarg); return 2; }
            continue;
        }
        if (opt == 'o') { out_path = optarg; continue; }
        if (opt == '?') { usage(argv[0], stderr); return 2; }
        for (size_t i = 0; i < collector_count; i++)
            if (collectors[i].flag == opt) { selected[i] = 1; any = 1; }
    }

    if (!any) { usage(argv[0], stderr); return 2; }

    FILE *out = stdout;
    if (out_path) {
        out = fopen(out_path, "w");
        if (!out) { perror(out_path); return 1; }
    }

    sg_node *root = sg_obj();
    for (size_t i = 0; i < collector_count; i++) {
        if (!selected[i]) continue;
        sg_node *section = collectors[i].fn();
        if (sg_empty(section)) sg_free(section);
        else sg_set(root, collectors[i].key, section);
    }
    sg_render(root, fmt, out);
    sg_free(root);

    if (out != stdout) fclose(out);
    return 0;
}
