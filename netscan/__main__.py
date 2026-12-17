import argparse
import csv
import json
import sys
import time

from .scanner import COMMON_PORTS, parse_ports, scan


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Find the devices on your local network and the services they expose.",
    )
    parser.add_argument("network", help="network to scan in CIDR form, e.g. 192.168.1.0/24")
    parser.add_argument("-p", "--ports", default="common", help="'common' (default) or a list like 22,80,8000-8010")
    parser.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table")
    parser.add_argument("-w", "--workers", type=int, default=64, help="parallel checks (default 64)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="seconds to wait per check")
    parser.add_argument("--allow-public", action="store_true", help="allow non-private ranges you are authorised to test")
    return parser


def print_table(hosts):
    if not hosts:
        print("No hosts answered.")
        return
    print(f"{'IP address':<16} {'Hostname':<32} Open ports")
    print("-" * 80)
    for h in hosts:
        ports = ", ".join(f"{p}/{COMMON_PORTS.get(p, '?')}" for p in h.open_ports) or "-"
        print(f"{h.ip:<16} {(h.hostname or '-')[:31]:<32} {ports}")


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        started = time.monotonic()
        hosts = scan(args.network, ports, args.workers, args.timeout, args.allow_public,
                     progress=lambda msg: print(msg, file=sys.stderr))
    except ValueError as exc:
        print(f"netscan: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        json.dump([h.to_dict() for h in hosts], sys.stdout, indent=2)
        print()
    elif args.format == "csv":
        writer = csv.writer(sys.stdout)
        writer.writerow(["ip", "hostname", "open_ports"])
        for h in hosts:
            writer.writerow([h.ip, h.hostname, " ".join(map(str, h.open_ports))])
    else:
        print_table(hosts)
    print(f"Done in {time.monotonic() - started:.1f}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
