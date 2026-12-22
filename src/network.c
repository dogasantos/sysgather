/*
 * Network collector: interfaces, DNS, routing and listening sockets.
 *
 * Every key is best-effort. When a source cannot be read the key is skipped
 * and the rest of the object is still returned. The module never writes to
 * stdout or stderr and never aborts.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "sg.h"

/* --- Small helpers ------------------------------------------------------- */

/* Count set bits across len bytes of a netmask (no contiguity assumed). */
static int popcount_bytes(const unsigned char *bytes, size_t len) {
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char b = bytes[i];
        while (b) { bits += b & 1; b >>= 1; }
    }
    return bits;
}

/* Decode an 8-hex-char little-endian address (as /proc stores it) to a dotted
 * quad. value = strtoul(hex,16); bytes are (v).(v>>8).(v>>16).(v>>24). */
static void hex_le_to_ipv4(const char *hex, char *out, size_t outsz) {
    unsigned long v = strtoul(hex, NULL, 16);
    snprintf(out, outsz, "%lu.%lu.%lu.%lu",
             v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff);
}

/* Decode a 32-hex-char IPv6 address (four little-endian 32-bit words, as
 * /proc stores it) into a compact string via inet_ntop. Returns 0 on success. */
static int hex_to_ipv6(const char *hex, char *out, size_t outsz) {
    if (strlen(hex) < 32) return -1;
    unsigned char raw[16];
    for (int i = 0; i < 16; i++) {
        char byte[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        if (!isxdigit((unsigned char)byte[0]) || !isxdigit((unsigned char)byte[1]))
            return -1;
        raw[i] = (unsigned char)strtoul(byte, NULL, 16);
    }
    /* Reverse byte order within each 4-byte word. */
    unsigned char addr[16];
    for (int w = 0; w < 4; w++)
        for (int b = 0; b < 4; b++)
            addr[w * 4 + b] = raw[w * 4 + (3 - b)];
    return inet_ntop(AF_INET6, addr, out, (socklen_t)outsz) ? 0 : -1;
}

/* --- interfaces ---------------------------------------------------------- */

static void collect_interfaces(sg_node *root) {
    struct ifaddrs *ifs = NULL;
    if (getifaddrs(&ifs) != 0) return;

    sg_node *arr = sg_arr();
    for (struct ifaddrs * i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_name) continue;
        if (strncmp(i->ifa_name, "lo", 2) == 0) continue;
        int fam = i->ifa_addr->sa_family;

        if (fam == AF_INET) {
            struct sockaddr_in *sa = (struct sockaddr_in *)i->ifa_addr;
            char ip[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip))) continue;
            int prefix = 0;
            if (i->ifa_netmask) {
                struct sockaddr_in *nm = (struct sockaddr_in *)i->ifa_netmask;
                prefix = popcount_bytes((unsigned char *)&nm->sin_addr, 4);
            }
            sg_push_str(arr, "%s: %s/%d", i->ifa_name, ip, prefix);
        } else if (fam == AF_INET6) {
            char host[NI_MAXHOST];
            if (getnameinfo(i->ifa_addr, sizeof(struct sockaddr_in6),
                            host, sizeof(host), NULL, 0, NI_NUMERICHOST) != 0)
                continue;
            char *pct = strchr(host, '%');   /* drop any "%scope" suffix */
            if (pct) *pct = '\0';
            int prefix = 0;
            if (i->ifa_netmask) {
                struct sockaddr_in6 *nm = (struct sockaddr_in6 *)i->ifa_netmask;
                prefix = popcount_bytes((unsigned char *)&nm->sin6_addr, 16);
            }
            sg_push_str(arr, "%s: %s/%d", i->ifa_name, host, prefix);
        }
    }
    freeifaddrs(ifs);

    if (sg_empty(arr)) sg_free(arr);
    else sg_set(root, "interfaces", arr);
}

/* --- nameservers --------------------------------------------------------- */

static void collect_nameservers(sg_node *root) {
    char *buf = sg_read_file("/etc/resolv.conf", NULL);
    if (!buf) return;

    sg_node *arr = sg_arr();
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *p = sg_trim(line);
        if (*p == '#' || *p == ';' || *p == '\0') continue;
        if (strncmp(p, "nameserver", 10) != 0) continue;
        char *rest = sg_trim(p + 10);
        if (*rest == '\0') continue;
        /* Keep only the address token. */
        char ip[128];
        sg_field(rest, 1, ' ', ip, sizeof(ip));
        if (ip[0]) sg_push_str(arr, "%s", ip);
    }
    free(buf);

    if (sg_empty(arr)) sg_free(arr);
    else sg_set(root, "nameservers", arr);
}

/* --- ip_forwarding ------------------------------------------------------- */

static void collect_ip_forwarding(sg_node *root) {
    char line[32];
    if (sg_read_line("/proc/sys/net/ipv4/ip_forward", line, sizeof(line)) != 0)
        return;
    char *v = sg_trim(line);
    sg_kv(root, "ip_forwarding", "%s",
          strcmp(v, "1") == 0 ? "enabled" : "disabled");
}

/* --- routes -------------------------------------------------------------- */

static void collect_routes(sg_node *root) {
    char *buf = sg_read_file("/proc/net/route", NULL);
    if (!buf) return;

    sg_node *arr = sg_arr();
    int header = 1;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (header) { header = 0; continue; }   /* skip the column header */

        char iface[64], dest_hex[16], gw_hex[16], mask_hex[16];
        sg_field(line, 1, '\t', iface, sizeof(iface));
        sg_field(line, 2, '\t', dest_hex, sizeof(dest_hex));
        sg_field(line, 3, '\t', gw_hex, sizeof(gw_hex));
        sg_field(line, 8, '\t', mask_hex, sizeof(mask_hex));
        if (!iface[0] || !dest_hex[0]) continue;

        unsigned long dest = strtoul(dest_hex, NULL, 16);
        unsigned long mask = strtoul(mask_hex, NULL, 16);
        unsigned char mb[4] = {
            (unsigned char)(mask & 0xff), (unsigned char)((mask >> 8) & 0xff),
            (unsigned char)((mask >> 16) & 0xff), (unsigned char)((mask >> 24) & 0xff)
        };
        int cidr = popcount_bytes(mb, 4);

        char gw[INET_ADDRSTRLEN];
        hex_le_to_ipv4(gw_hex, gw, sizeof(gw));

        if (dest == 0 && mask == 0) {
            sg_push_str(arr, "default via %s dev %s", gw, iface);
        } else {
            char dst[INET_ADDRSTRLEN];
            hex_le_to_ipv4(dest_hex, dst, sizeof(dst));
            sg_push_str(arr, "%s/%d via %s dev %s", dst, cidr, gw, iface);
        }
    }
    free(buf);

    if (sg_empty(arr)) sg_free(arr);
    else sg_set(root, "routes", arr);
}

/* --- listening_ports ----------------------------------------------------- */

struct sock_ent {
    char proto[8];
    int port;
    char text[256];
};

struct sock_list {
    struct sock_ent *items;
    size_t count, cap;
};

static void sock_list_push(struct sock_list *l, const struct sock_ent *e) {
    if (l->count == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 32;
        struct sock_ent *grown = realloc(l->items, cap * sizeof(*grown));
        if (!grown) return;
        l->items = grown;
        l->cap = cap;
    }
    l->items[l->count++] = *e;
}

/* --- inode -> process map (best-effort) ---------------------------------- */

struct pid_ent {
    unsigned long ino;
    int pid;
    char comm[64];
    struct pid_ent *next;
};

static int all_digits(const char *s) {
    if (!*s) return 0;
    for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

static struct pid_ent *build_pid_map(void) {
    DIR *proc = opendir("/proc");
    if (!proc) return NULL;

    struct pid_ent *head = NULL;
    struct dirent *de;
    while ((de = readdir(proc)) != NULL) {
        if (!all_digits(de->d_name)) continue;
        int pid = atoi(de->d_name);

        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
        DIR *fd = opendir(fdpath);
        if (!fd) continue;

        char comm[64] = "";
        int have_comm = 0;
        struct dirent *fe;
        while ((fe = readdir(fd)) != NULL) {
            if (fe->d_name[0] == '.') continue;
            char link[320], target[128];
            snprintf(link, sizeof(link), "/proc/%d/fd/%s", pid, fe->d_name);
            ssize_t n = readlink(link, target, sizeof(target) - 1);
            if (n < 0) continue;
            target[n] = '\0';
            if (strncmp(target, "socket:[", 8) != 0) continue;
            unsigned long ino = strtoul(target + 8, NULL, 10);
            if (!ino) continue;

            if (!have_comm) {
                char cpath[64];
                snprintf(cpath, sizeof(cpath), "/proc/%d/comm", pid);
                if (sg_read_line(cpath, comm, sizeof(comm)) != 0) comm[0] = '\0';
                have_comm = 1;
            }
            struct pid_ent *e = malloc(sizeof(*e));
            if (!e) continue;
            e->ino = ino;
            e->pid = pid;
            sg_copy(e->comm, sizeof(e->comm), comm);
            e->next = head;
            head = e;
        }
        closedir(fd);
    }
    closedir(proc);
    return head;
}

static const struct pid_ent *pid_lookup(const struct pid_ent *head,
                                        unsigned long ino) {
    for (const struct pid_ent *e = head; e; e = e->next)
        if (e->ino == ino) return e;
    return NULL;
}

static void pid_map_free(struct pid_ent *head) {
    while (head) {
        struct pid_ent *next = head->next;
        free(head);
        head = next;
    }
}

/* Parse one /proc/net/{tcp,tcp6,udp,udp6} file into the socket list. */
static void parse_sockets(const char *path, const char *proto, int is6,
                          const char *state_hex, struct sock_list *list,
                          const struct pid_ent *pids) {
    char *buf = sg_read_file(path, NULL);
    if (!buf) return;

    int header = 1;
    char *lsave = NULL;
    for (char *line = strtok_r(buf, "\n", &lsave); line;
         line = strtok_r(NULL, "\n", &lsave)) {
        if (header) { header = 0; continue; }

        /* Columns are whitespace-separated with a leading space: tokenize so
         * empty leading fields do not appear. token2=local, token4=state,
         * token10=inode. */
        char *tsave = NULL;
        char *tok = strtok_r(line, " ", &tsave);
        int idx = 1;
        const char *local = NULL, *state = NULL, *inode = NULL;
        while (tok) {
            if (idx == 2) local = tok;
            else if (idx == 4) state = tok;
            else if (idx == 10) inode = tok;
            tok = strtok_r(NULL, " ", &tsave);
            idx++;
        }
        if (!local || !state) continue;
        if (strcmp(state, state_hex) != 0) continue;

        char *colon = strrchr(local, ':');
        if (!colon) continue;
        *colon = '\0';
        const char *addr_hex = local;
        const char *port_hex = colon + 1;
        int port = (int)strtoul(port_hex, NULL, 16);

        char addr[INET6_ADDRSTRLEN];
        if (is6) {
            if (hex_to_ipv6(addr_hex, addr, sizeof(addr)) != 0) continue;
        } else {
            hex_le_to_ipv4(addr_hex, addr, sizeof(addr));
        }

        struct sock_ent e;
        sg_copy(e.proto, sizeof(e.proto), proto);
        e.port = port;
        int written = snprintf(e.text, sizeof(e.text), "%s %s:%d",
                               proto, addr, port);

        if (pids && inode && written > 0 && (size_t)written < sizeof(e.text)) {
            unsigned long ino = strtoul(inode, NULL, 10);
            const struct pid_ent *pe = ino ? pid_lookup(pids, ino) : NULL;
            if (pe)
                snprintf(e.text + written, sizeof(e.text) - (size_t)written,
                         " pid=%d (%s)", pe->pid, pe->comm);
        }
        sock_list_push(list, &e);
    }
    free(buf);
}

static int sock_cmp(const void *a, const void *b) {
    const struct sock_ent *x = a, *y = b;
    int c = strcmp(x->proto, y->proto);
    if (c) return c;
    if (x->port != y->port) return x->port < y->port ? -1 : 1;
    return strcmp(x->text, y->text);
}

static void collect_listening_ports(sg_node *root) {
    struct pid_ent *pids = build_pid_map();   /* NULL when unavailable */
    struct sock_list list = { NULL, 0, 0 };

    parse_sockets("/proc/net/tcp",  "tcp",  0, "0A", &list, pids);
    parse_sockets("/proc/net/tcp6", "tcp6", 1, "0A", &list, pids);
    parse_sockets("/proc/net/udp",  "udp",  0, "07", &list, pids);
    parse_sockets("/proc/net/udp6", "udp6", 1, "07", &list, pids);

    pid_map_free(pids);

    if (list.count == 0) { free(list.items); return; }

    qsort(list.items, list.count, sizeof(list.items[0]), sock_cmp);

    sg_node *arr = sg_arr();
    for (size_t i = 0; i < list.count; i++)
        sg_push_str(arr, "%s", list.items[i].text);
    free(list.items);

    if (sg_empty(arr)) sg_free(arr);
    else sg_set(root, "listening_ports", arr);
}

/* --- entry point --------------------------------------------------------- */

sg_node *collect_network(void) {
    sg_node *root = sg_obj();
    if (!root) return NULL;

    collect_interfaces(root);
    collect_nameservers(root);
    collect_ip_forwarding(root);
    collect_routes(root);
    collect_listening_ports(root);

    return root;
}
