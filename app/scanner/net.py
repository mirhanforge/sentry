"""Network primitives: target expansion, port profiles, async TCP connect scan."""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Callable, Iterable, List

MAX_HOSTS_DEFAULT = 64

# ---------------------------------------------------------------------------
# Port profiles
# ---------------------------------------------------------------------------

TOP_100 = sorted({
    21, 22, 23, 25, 53, 69, 79, 80, 81, 88, 110, 111, 113, 123, 135, 137, 139,
    143, 161, 162, 179, 179, 389, 443, 445, 465, 500, 512, 513, 514, 515, 548,
    554, 587, 623, 626, 631, 636, 873, 990, 993, 995, 1025, 1026, 1027, 1028,
    1029, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 2379,
    3000, 3306, 3372, 3389, 3690, 4444, 5000, 5060, 5432, 5555, 5601, 5672,
    5900, 5901, 6000, 6379, 6443, 7000, 8000, 8008, 8080, 8081, 8443, 8888,
    8983, 9000, 9090, 9200, 9300, 9418, 10000, 10243, 11211, 15672, 27017,
    27018, 49152, 50000, 60000, 65535,
})

def _etc_services_ports(max_port: int = 10000) -> set[int]:
    """Load well-known ports from /etc/services (falls back to empty set)."""
    ports: set[int] = set()
    try:
        with open("/etc/services", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("#"):
                    continue
                m = re.match(r"^[^\s\t]+\s+(\d+)/(tcp|udp)", line)
                if m and 1 <= int(m.group(1)) <= max_port:
                    ports.add(int(m.group(1)))
    except OSError:
        pass
    return ports


_ETC_PORTS = _etc_services_ports()

PORT_PROFILES = {
    "top100": ("Top 100 ports", TOP_100),
    "common": ("Common ports (~1000)", sorted(set(TOP_100) | _ETC_PORTS)),
    "fast": ("1-1024 (well-known)", list(range(1, 1025))),
    "full": ("1-65535 (all TCP)", list(range(1, 65536))),
}


def parse_port_spec(spec: str) -> List[int]:
    """Parse a port spec like '22,80,443,8000-8100' into a sorted port list."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d+)\s*-\s*(\d+)", part)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            lo, hi = max(1, min(lo, hi)), min(65535, max(lo, hi))
            ports.update(range(lo, hi + 1))
        elif re.fullmatch(r"\d+", part):
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
        else:
            raise ValueError(f"invalid port spec: {part!r}")
    return sorted(ports)


# ---------------------------------------------------------------------------
# Target expansion
# ---------------------------------------------------------------------------

def expand_targets(raw_targets: str, max_hosts: int = MAX_HOSTS_DEFAULT) -> List[str]:
    """Accept a newline/comma separated list of hostnames, IPs or CIDRs."""
    targets: List[str] = []
    seen: set[str] = set()
    for token in re.split(r"[\n,\s]+", raw_targets.strip()):
        if not token:
            continue
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            hosts = net.hosts() if net.prefixlen < 31 else [net.network_address]
            for h in hosts:
                addr = str(h)
                if addr not in seen:
                    seen.add(addr)
                    targets.append(addr)
                    if len(targets) >= max_hosts:
                        return targets
        elif token not in seen:
            seen.add(token)
            targets.append(token)
            if len(targets) >= max_hosts:
                return targets
    return targets


# ---------------------------------------------------------------------------
# Async TCP connect scan
# ---------------------------------------------------------------------------

async def scan_ports(
    host: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    concurrency: int = 800,
    on_progress: Callable[[int, int], None] | None = None,
) -> List[int]:
    sem = asyncio.Semaphore(concurrency)
    ports = list(ports)
    open_ports: List[int] = []
    done = 0
    total = len(ports)

    async def probe(port: int) -> None:
        nonlocal done
        async with sem:
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout
                )
                open_ports.append(port)
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                pass
        done += 1
        if on_progress and (done % 256 == 0 or done == total):
            on_progress(done, total)

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(open_ports)
