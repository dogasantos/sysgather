# sysgather

Host information gathering for Linux, written in portable C with no runtime dependencies. It reads what a system exposes about itself and prints a single report in text, JSON or a grep-friendly flat list. It is meant for authorized post-access review on a pentest and for administrators auditing a host they manage.

[![build](https://github.com/dogasantos/sysgather/actions/workflows/build.yml/badge.svg)](https://github.com/dogasantos/sysgather/actions/workflows/build.yml)

## What it collects

Each section is one flag. Pick the sections you want, or `-a` for all.

| Flag | Section | Contents |
|---|---|---|
| `-e` | environment | host id, container runtime, distro, kernel, CPU, memory and uptime, risky mounts, kernel metrics, libc and compiler |
| `-n` | network | interfaces with IPv4/IPv6 and prefix, nameservers, IP forwarding, routes, listening TCP/UDP ports with the owning process |
| `-s` | security | ASLR, suid_dumpable, mmap_min_addr, NX, ASCII-armor, LSM state (SELinux, AppArmor, grsecurity, PaX), SUID/SGID files, world-writable files and directories, files carrying capabilities, interesting files, SSH private keys as base64 |
| `-d` | services | init system, cron jobs, systemd units and timers, sudoers rules with NOPASSWD flagged, running processes |
| `-u` | user | current user and groups, readable `/etc/shadow` hashes, interesting shell and MySQL history lines, credential files in `$HOME` |

SUID files whose name matches a known GTFOBins binary are flagged. The filesystem is walked once for the whole security section, so a scan from `/` traverses the tree a single time.

## Build

Needs a C11 compiler, make and libc headers. No third-party libraries.

```bash
git clone https://github.com/dogasantos/sysgather.git
cd sysgather
make
```

Run the unit tests with `make test`. Install to `/usr/local/bin` with `make install` (honors `PREFIX` and `DESTDIR`).

## Usage

```
sysgather [options] <sections>

Sections:
  -e    environment   system, kernel and hardware
  -n    network       interfaces, routes and listening ports
  -s    security      hardening state and risky files
  -d    services      cron, systemd, sudoers and processes
  -u    user          current user, history and credentials
  -a    all           run every section

Options:
  -f, --format FORMAT  text (default), json or grep
  -o, --output FILE    write to FILE instead of stdout
  -h, --help           show this help
  -V, --version        show the version
```

Examples:

```bash
sysgather -a                      # everything, as text
sysgather -snu -f json            # three sections, as JSON
sysgather -a -f grep | grep suid  # flat key/value, one finding per line
sysgather -a -f json -o host.json # save the report
```

## Output formats

The same data renders three ways from one pass. Text is for reading on a terminal. JSON is for pipelines and `jq`. Grep is a flat `section.path<TAB>value` list for `awk`, `cut` and `grep`.

Text:

```
[*] Security
  + Aslr: full
  + Nx: present
  + Suid sgid files
    - /usr/bin/passwd (root:root 4755)
    - /usr/bin/sudo (root:root 4755) [GTFOBins]
```

JSON:

```json
{
  "environment": {
    "distro": "Debian GNU/Linux 12 (bookworm)",
    "kernel": { "release": "6.1.0", "machine": "x86_64", "hostname": "web01" },
    "container": "docker"
  },
  "network": {
    "listening_ports": [ "tcp 0.0.0.0:22 pid=712 (sshd)" ]
  }
}
```

Grep:

```
network.interfaces.0	eth0: 172.17.0.7/16
network.ip_forwarding	enabled
security.suid_sgid_files.0	/usr/bin/passwd (root:root 4755)
```

## Design

The code is split into a small core and one file per section under `src/`.

- `sg.h` is the contract every collector builds against.
- `node.c` holds the document tree and the three renderers.
- `util.c` has the string, file and identity helpers.
- `walk.c` is the single-pass filesystem walk.
- `environ.c`, `network.c`, `security.c`, `services.c`, `user.c` are the collectors.

A collector returns a tree of nodes and never prints. The format is chosen once, at render time, so adding a section or a fourth format touches one place. The build turns on `-Wall -Wextra`, `-D_FORTIFY_SOURCE=2`, stack protector and PIE, and CI runs the binary under AddressSanitizer and UndefinedBehaviorSanitizer.

## Credits

Base64 encoding uses [NibbleAndAHalf](https://github.com/superwills/NibbleAndAHalf) by William Sherif, under its zlib-style license (`src/base64.h`).

Author: Douglas Santos ([@dogasantos](https://github.com/dogasantos)). First published in 2010. Licensed under the GNU GPL.
