/*
 * Single-pass filesystem walk.
 *
 * The 2010 tool walked the whole tree once per question (suid files, writable
 * files, writable directories, each interesting-file pattern, each SSH key
 * name), so a scan from "/" meant a dozen full traversals. Here the security
 * module walks once and classifies every entry in its callback.
 */
#include <ftw.h>
#include <string.h>

#include "sg.h"

/* FTW_ACTIONRETVAL lets the callback prune a subtree (glibc). Without it, as on
 * BSD and macOS, the walk still skips the entries but descends into them. The
 * tool targets Linux, where the prune keeps it from walking into /proc. */
#ifndef FTW_ACTIONRETVAL
#define FTW_ACTIONRETVAL 0
#define FTW_SKIP_SUBTREE 0
#endif

/* nftw calls a plain function, so the current walk's callback and context are
 * held here for the duration of one sg_walk call. The tool is single-threaded
 * and never nests walks. */
static sg_walk_fn current_fn;
static void *current_ctx;

static int is_skipped(const char *path) {
    return strcmp(path, "/proc") == 0 || strncmp(path, "/proc/", 6) == 0 ||
           strcmp(path, "/sys") == 0  || strncmp(path, "/sys/", 5) == 0 ||
           strcmp(path, "/dev") == 0  || strncmp(path, "/dev/", 5) == 0;
}

static int visit(const char *path, const struct stat *st, int type, struct FTW *ftw) {
    (void)ftw;
    if (is_skipped(path))
        return type == FTW_D ? FTW_SKIP_SUBTREE : 0;
    if (type == FTW_F || type == FTW_D)
        current_fn(path, st, type == FTW_D, current_ctx);
    return 0;
}

int sg_walk(const char *root, sg_walk_fn fn, void *ctx) {
    current_fn = fn;
    current_ctx = ctx;
    /* FTW_PHYS: do not follow symlinks, so the walk cannot loop or escape. */
    return nftw(root, visit, 16, FTW_PHYS | FTW_ACTIONRETVAL);
}
