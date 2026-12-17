import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    139: "netbios", 143: "imap", 443: "https", 445: "smb", 548: "afp", 631: "ipp",
    1883: "mqtt", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9100: "printer",
}


@dataclass
class Host:
    ip: str
    hostname: str = ""
    open_ports: list = field(default_factory=list)

    def to_dict(self):
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "open_ports": [{"port": p, "service": COMMON_PORTS.get(p, "")} for p in self.open_ports],
        }


def parse_ports(spec):
    """'22,80,8000-8010' -> [22, 80, 8000, ..., 8010]. 'common' -> the well-known list."""
    if spec == "common":
        return sorted(COMMON_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            low, high = (int(x) for x in part.split("-", 1))
            if low > high:
                raise ValueError(f"Port range {part} runs backwards.")
            ports.update(range(low, high + 1))
        elif part:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("Ports must be between 1 and 65535.")
    return sorted(ports)


def targets(network, allow_public=False):
    net = ipaddress.ip_network(network, strict=False)
    if not allow_public and not (net.is_private or net.is_loopback):
        raise ValueError(
            f"{net} is not a private network. Only scan networks you own or have permission to test "
            "(use --allow-public if you do)."
        )
    if net.num_addresses > 4096:
        raise ValueError(f"{net} has {net.num_addresses} addresses; use a /20 or smaller.")
    return [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]


def ping(ip, timeout=1.0):
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout + 1).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def port_open(ip, port, timeout=0.5):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def is_up(ip, probe_ports, timeout):
    """ICMP first; many devices block ping, so fall back to a couple of TCP ports."""
    return ping(ip, timeout) or any(port_open(ip, p, timeout / 2) for p in probe_ports)


def scan(network, ports, workers=64, timeout=1.0, allow_public=False, progress=None):
    ips = targets(network, allow_public)
    # Short port lists are all used for discovery; long ones use a few that most devices answer on.
    probe = ports if len(ports) <= 8 else [p for p in (80, 443, 22, 445) if p in ports] or ports[:4]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        alive = [ip for ip, up in zip(ips, pool.map(lambda ip: is_up(ip, probe, timeout), ips)) if up]
        if progress:
            progress(f"{len(alive)} of {len(ips)} hosts are up; checking {len(ports)} ports on each")

        jobs = [(ip, port) for ip in alive for port in ports]
        results = pool.map(lambda job: port_open(*job, timeout=timeout / 2), jobs)
        open_by_ip = {ip: [] for ip in alive}
        for (ip, port), is_open in zip(jobs, results):
            if is_open:
                open_by_ip[ip].append(port)

        names = pool.map(reverse_dns, alive)
        hosts = [Host(ip, name, open_by_ip[ip]) for ip, name in zip(alive, names)]

    return sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
