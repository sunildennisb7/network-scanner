# netscan: local network scanner (Python)

A command-line tool that finds the devices on your network and the services
they expose: routers, printers, NAS boxes, Raspberry Pis, forgotten dev servers.
It uses only the Python standard library, so there's nothing to install.

I first wrote this kind of scanner in May 2020, alongside the network and
security lessons I was teaching on my Tech Cookie YouTube channel.

_Rebuilt in 2026 with AI-assisted coding from my original May 2020 project (original code lost)._

> **Use it responsibly.** Only scan networks you own or have written permission
> to test. By default netscan refuses anything outside private address ranges
> (`10.x`, `172.16–31.x`, `192.168.x`, loopback).

## Usage

```bash
python -m netscan 192.168.1.0/24
```

```
14 of 254 hosts are up; checking 23 ports on each
IP address       Hostname                         Open ports
--------------------------------------------------------------------------------
192.168.1.1      router.lan                       53/dns, 80/http, 443/https
192.168.1.20     nas.lan                          22/ssh, 445/smb, 548/afp
192.168.1.31     -                                9100/printer, 631/ipp
Done in 6.2s
```

Options:

| Option | What it does |
| --- | --- |
| `-p 22,80,8000-8010` | Ports to check (default `common`: 23 well-known ports) |
| `-f json` / `-f csv` | Machine-readable output |
| `-w 128` | Parallel checks (default 64) |
| `-t 0.5` | Seconds to wait per check (default 1) |
| `--allow-public` | Scan a non-private range you are authorised to test |

## How it works

1. **Expand the range.** `ipaddress` turns `192.168.1.0/24` into the 254
   usable host addresses. Ranges bigger than a `/20` are refused.
2. **Find live hosts.** Each address gets one ICMP ping using the system
   `ping` command (with the right flags for Windows, macOS or Linux). Many
   phones and Windows PCs ignore ping, so a host that doesn't answer is also
   tried on a few TCP ports before it counts as down.
3. **Check ports.** Each live host is checked with a TCP connect on every
   requested port. A completed handshake means something is listening.
4. **Name hosts.** A reverse DNS lookup adds names such as `router.lan`.

All network calls run in a thread pool, because the work is waiting on the
network, not on the CPU. A /24 with the default ports takes seconds, not
minutes.

## Tests

```bash
python -m unittest discover -s tests -t .
```

13 tests cover port parsing, range rules, real open and closed ports on
localhost, discovery with mocked network calls, and the command line. CI runs
them on Linux, macOS and Windows.

## Licence

MIT
