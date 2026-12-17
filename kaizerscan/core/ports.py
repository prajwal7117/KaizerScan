"""TCP connect scanner with banner and service detection.

Mirrors the nmap/masscan model without raw sockets: concurrent connect() probes,
port-to-service mapping, then protocol-appropriate banner grabs.
"""

from __future__ import annotations

import concurrent.futures as cf
import os
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import util

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 162, 179,
    389, 443, 445, 464, 500, 512, 513, 514, 515, 548, 554, 587, 623, 631,
    636, 873, 902, 989, 990, 993, 995, 1025, 1080, 1099, 1433, 1521, 1723,
    1883, 1900, 2049, 2121, 2181, 2222, 2375, 2376, 2379, 3000, 3128, 3260,
    3306, 3389, 4000, 4443, 4444, 5000, 5060, 5353, 5432, 5555, 5601, 5672,
    5900, 5984, 5985, 5986, 6379, 6443, 7001, 7070, 8000, 8008, 8080, 8081,
    8085, 8088, 8090, 8161, 8443, 8888, 8983, 9000, 9001, 9042, 9090, 9092,
    9200, 9300, 9418, 10000, 10250, 11211, 15672, 27017, 27018, 50000,
]

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    81: "http-alt", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 512: "rexec", 513: "rlogin",
    514: "rsh", 515: "lpd", 548: "afp", 554: "rtsp", 587: "smtp-submission",
    631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps",
    995: "pop3s", 1080: "socks", 1099: "rmi", 1433: "mssql", 1521: "oracle",
    1723: "pptp", 1883: "mqtt", 2049: "nfs", 2121: "ftp-alt", 2181: "zookeeper",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 2379: "etcd",
    3000: "http-dev", 3128: "squid", 3260: "iscsi", 3306: "mysql",
    3389: "rdp", 4000: "http-alt", 4443: "https-alt", 5000: "http-alt",
    5060: "sip", 5432: "postgres", 5555: "adb", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm-tls",
    6379: "redis", 6443: "k8s-api", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8088: "http-alt",
    8161: "activemq", 8443: "https-alt", 8888: "http-alt", 8983: "solr",
    9000: "http-alt", 9042: "cassandra", 9090: "http-alt", 9092: "kafka",
    9200: "elasticsearch", 9300: "elasticsearch", 9418: "git", 10000: "webmin",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq", 27017: "mongodb",
    27018: "mongodb", 50000: "db2",
}

HTTPS_PORTS = {443, 465, 636, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443}
HTTP_PORTS = {80, 81, 3000, 4000, 5000, 7001, 8000, 8008, 8080, 8081, 8085, 8088, 8090, 8161, 8888, 8983, 9000, 9001, 9090, 9200, 10000, 15672}

BANNER_PROBES = {
    21: b"",
    22: b"",
    23: b"",
    25: b"EHLO kzr.local\r\n",
    110: b"",
    143: b"a1 CAPABILITY\r\n",
    3306: b"",
    5432: b"",
    6379: b"INFO\r\n",
    11211: b"stats\r\n",
    27017: b"",
}


@dataclass
class PortResult:
    host: str
    port: int
    state: str = "closed"
    service: str = ""
    banner: str = ""
    tls: bool = False
    server: str = ""

    def as_dict(self) -> dict:
        return {
            "host": self.host, "port": self.port, "state": self.state,
            "service": self.service, "banner": self.banner, "tls": self.tls,
            "server": self.server,
        }


def parse_ports(spec: str) -> list[int]:
    spec = (spec or "top100").strip().lower()
    if spec.startswith("top"):
        try:
            n = int(spec[3:] or 100)
        except ValueError:
            n = 100
        return TOP_PORTS[: max(1, min(n, len(TOP_PORTS)))]
    if spec in ("all", "full"):
        return list(range(1, 65536))
    if spec in ("common", "default"):
        return TOP_PORTS[:100]
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                a, b = int(lo), int(hi)
            except ValueError:
                continue
            a, b = max(1, min(a, b)), min(65535, max(a, b))
            ports.update(range(a, b + 1))
        elif part.isdigit():
            port = int(part)
            if 1 <= port <= 65535:
                ports.add(port)
    return sorted(ports)


def _connect(host: str, port: int, timeout: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _grab(host: str, port: int, timeout: float) -> tuple[str, str, bool]:
    """Return (banner, server_header, tls)."""
    tls = port in HTTPS_PORTS
    banner = ""
    server = ""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        sock: Any = raw
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw, server_hostname=host)
        try:
            if port in HTTP_PORTS or tls:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KaizerScan/1.0\r\nConnection: close\r\n\r\n"
                sock.sendall(req.encode())
            else:
                probe = BANNER_PROBES.get(port, b"\r\n")
                if probe:
                    sock.sendall(probe)
            data = sock.recv(1024)
            banner = data.decode("utf-8", "replace")
            for line in banner.splitlines():
                if line.lower().startswith("server:"):
                    server = line.split(":", 1)[1].strip()
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
    except Exception:
        pass
    return util.oneline(banner, 140), server, tls


def scan_host(host: str, ports: Iterable[int], concurrency: int = 100, timeout: float = 1.2) -> list[PortResult]:
    ports = list(ports)
    open_ports: list[int] = []

    def probe(port: int) -> int | None:
        return port if _connect(host, port, timeout) else None

    with cf.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        for result in pool.map(probe, ports):
            if result is not None:
                open_ports.append(result)
    out: list[PortResult] = []
    for port in sorted(open_ports):
        banner, server, tls = _grab(host, port, timeout)
        service = PORT_SERVICES.get(port, "")
        if not service and banner:
            low = banner.lower()
            if low.startswith("ssh-"):
                service = "ssh"
            elif low.startswith("220") and "ftp" in low:
                service = "ftp"
            elif low.startswith("http/"):
                service = "https" if tls else "http"
            elif "smtp" in low:
                service = "smtp"
            elif "mysql" in low:
                service = "mysql"
        out.append(PortResult(host=host, port=port, state="open", service=service,
                              banner=banner, tls=tls, server=server))
    return out


def scan(host: str, spec: str, bus: Any, store: Any = None, concurrency: int = 100) -> list[PortResult]:
    ports = parse_ports(spec)
    bus.log("port", f"port scan {host}: {len(ports)} ports (top {min(len(ports), len(TOP_PORTS))})")

    # Prefer a real nmap when it is installed; fall back to the built-in
    # connect scanner on any failure.  Imported lazily to avoid a cycle.
    results = None
    if len(ports) <= 4096 and not os.environ.get("KZR_NO_NMAP"):
        try:
            from . import toolbox
            results = toolbox.nmap_results(host, ports, bus)
        except Exception as exc:  # noqa: BLE001 - never let the adapter break a scan
            bus.log("warn", f"nmap adapter error: {type(exc).__name__}: {exc}")
            results = None
    if results is None:
        results = scan_host(host, ports, concurrency=concurrency)
    for r in results:
        line = f"{host}:{r.port:<5} open  {r.service or 'unknown'}"
        if r.server:
            line += f"  {r.server}"
        elif r.banner:
            line += f"  {r.banner[:70]}"
        bus.log("port", line, host=host, port=r.port, service=r.service)
        if store is not None:
            store.add_asset("port", f"{host}:{r.port}", r.as_dict())
    if not results:
        bus.log("port", f"{host}: no open ports in the selected range")
    return results
