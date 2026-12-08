"""Service identification: banner grabbing, HTTP probing and TLS introspection."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import ssl
from dataclasses import dataclass, field

from .der import parse_certificate

SERVICE_BY_PORT: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp",
    79: "finger", 80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 512: "exec",
    513: "login", 514: "shell", 515: "printer", 548: "afp", 554: "rtsp",
    587: "submission", 623: "ipmi", 631: "ipp", 636: "ldaps", 873: "rsync",
    990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1521: "oracle-tns", 1723: "pptp", 1883: "mqtt",
    2049: "nfs", 2181: "zookeeper", 2375: "docker-api", 2376: "docker-api-tls",
    2379: "etcd", 3000: "http-alt", 3306: "mysql", 3372: "rpc",
    3389: "ms-wbt-server", 3690: "svn", 5000: "http-alt", 5060: "sip",
    5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5901: "vnc-1", 6000: "x11", 6379: "redis", 6443: "kube-apiserver",
    7000: "http-alt", 8000: "http-alt", 8080: "http-alt", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 8983: "solr", 9000: "http-alt",
    9090: "prometheus", 9200: "elasticsearch", 9300: "elasticsearch-cluster",
    9418: "git", 10000: "http-alt", 11211: "memcached", 15672: "rabbitmq-mgmt",
    27017: "mongodb", 27018: "mongodb",
}

HTTP_PORTS = {80, 3000, 5000, 5601, 7000, 8000, 8080, 8081, 8088, 8888,
              8983, 9000, 9090, 9200, 9418, 9999, 10000, 15672, 2375, 5984}
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 2376, 8443, 9443, 6443}
# Services that speak first (banner without sending anything)
GREET_FIRST_PORTS = {21, 25, 110, 143, 465, 993, 995, 220, 179, 3306, 853}

USER_AGENT = "Mozilla/5.0 (compatible; Sentry/1.0)"


@dataclass
class ServiceInfo:
    port: int
    service: str
    banner: str = ""
    http: dict = field(default_factory=dict)   # status, headers, server, title
    tls: dict = field(default_factory=dict)    # version, cipher, cert


def _unverified_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def tls_handshake(host: str, port: int, timeout: float,
                        ctx: ssl.SSLContext | None = None) -> ssl.SSLObject | None:
    ctx = ctx or _unverified_context()
    kwargs = {} if _is_ip(host) else {"server_hostname": host}
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, **kwargs), timeout
        )
    except Exception:
        return None
    ssl_obj = writer.get_extra_info("ssl_object")
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    del reader
    return ssl_obj


def tls_details(ssl_obj: ssl.SSLObject) -> dict:
    details: dict = {"version": ssl_obj.version() or ""}
    cipher = ssl_obj.cipher()
    if cipher:
        details["cipher"] = cipher[0]
    try:
        der = ssl_obj.getpeercert(binary_form=True)
    except Exception:
        der = None
    if der:
        details["cert"] = parse_certificate(der)
    return details


async def http_request(host: str, port: int, path: str = "/", method: str = "GET",
                       timeout: float = 5.0, tls: bool = False) -> dict | None:
    ctx = _unverified_context() if tls else None
    kwargs = {} if _is_ip(host) else {"server_hostname": host}
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, **kwargs), timeout
        )
        req = (
            f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(16384), timeout)
        writer.close()
        await writer.wait_closed()
    except Exception:
        return None
    if not raw:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    if not lines or not lines[0].upper().startswith("HTTP/"):
        return None
    status_line = lines[0].split(" ", 2)
    result: dict = {"method": method, "path": path, "tls": tls,
                    "status": int(status_line[1]) if len(status_line) > 1 else 0,
                    "headers": {}}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            result["headers"][k.strip().lower()] = v.strip()
    body_text = body.decode("utf-8", "replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.I | re.S)
    if m:
        result["title"] = m.group(1).strip()[:200]
    result["server"] = result["headers"].get("server", "")
    result["body_sample"] = body_text[:4000]
    return result


async def raw_banner(host: str, port: int, timeout: float, send_probe: bool = True) -> str:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
        banner = ""
        try:
            banner = (await asyncio.wait_for(reader.read(1024), min(timeout, 2.0))).decode(
                "latin-1", "replace").strip()
        except (asyncio.TimeoutError, OSError):
            if send_probe and port not in GREET_FIRST_PORTS and port not in HTTP_PORTS:
                writer.write(b"\r\n")
                await writer.drain()
                try:
                    banner = (await asyncio.wait_for(reader.read(1024), 1.5)).decode(
                        "latin-1", "replace").strip()
                except (asyncio.TimeoutError, OSError):
                    pass
        writer.close()
        await writer.wait_closed()
        return banner[:512]
    except Exception:
        return ""


def identify(port: int, banner: str) -> str:
    guess = SERVICE_BY_PORT.get(port, "unknown")
    low = banner.lower()
    if "ssh-" in low:
        return "ssh"
    if "http/" in low and (banner.lstrip().upper().startswith("HTTP")):
        return "https" if port in TLS_PORTS else "http"
    if "ftp" in low:
        return "ftp"
    if "smtp" in low or "mail server" in low or low.startswith("220"):
        return "smtp"
    if low.startswith("220") and "serv" in low:
        return "ftp"
    if low.startswith("+ok"):
        return "pop3"
    if "redis" in low and "-err" in low:
        return "redis"
    if "mysql" in low:
        return "mysql"
    if "postgresql" in low or low.startswith("error:"):
        return "postgresql"
    if "svn" in low:
        return "svn"
    if "http" in low and port in HTTP_PORTS:
        return "http"
    return guess


async def detect_service(host: str, port: int, timeout: float = 3.0) -> ServiceInfo:
    info = ServiceInfo(port=port, service=SERVICE_BY_PORT.get(port, "unknown"))

    # 1) Try plain HTTP on HTTP-ish ports
    if port in HTTP_PORTS:
        resp = await http_request(host, port, timeout=timeout + 2)
        if resp:
            info.http = resp
            info.banner = (resp.get("server") or "") + (
                f" // {resp['title']}" if resp.get("title") else "")
            info.service = identify(port, info.banner or "HTTP/")
            if not info.banner and resp.get("title"):
                info.banner = resp["title"]
            if not info.banner:
                info.banner = f"HTTP {resp['status']}"

    # 2) TLS on TLS ports (or opportunistically when nothing else answered)
    if port in TLS_PORTS or (not info.http and port not in GREET_FIRST_PORTS and port not in HTTP_PORTS and port not in {22, 23, 25, 110, 143}):
        ssl_obj = await tls_handshake(host, port, timeout + 2)
        if ssl_obj:
            info.tls = tls_details(ssl_obj)
            if port in TLS_PORTS:
                info.service = "https" if port in {443, 8443, 6443, 9443} else info.service

    # 3) Raw banner grab for everything else (and for SSH etc.)
    if not info.banner:
        banner = await raw_banner(host, port, timeout)
        info.banner = banner
        if banner:
            info.service = identify(port, banner)

    # 4) Opportunistic HTTP probe for otherwise-silent unknown ports
    if (not info.banner and not info.tls and port not in GREET_FIRST_PORTS
            and port not in HTTP_PORTS and port not in SERVICE_BY_PORT):
        resp = await http_request(host, port, timeout=timeout + 2)
        if resp:
            info.http = resp
            info.banner = (resp.get("server") or "") + (
                f" // {resp['title']}" if resp.get("title") else "") or f"HTTP {resp['status']}"
            info.service = "http"

    # Certificate material: TLS 1.3 does not expose binary certs, retry at 1.2
    if info.tls and not info.tls.get("cert"):
        ssl_obj = await _tls12_handshake(host, port, timeout)
        if ssl_obj:
            cert = tls_details(ssl_obj).get("cert")
            if cert:
                info.tls["cert"] = cert

    if not info.banner and info.tls:
        subject = (info.tls.get("cert") or {}).get("subject", "")
        info.banner = f"TLS {info.tls.get('version', '?')} {info.tls.get('cipher', '')}" + (
            f" cert subject={subject}" if subject else "")

    if info.service == "unknown":
        info.service = SERVICE_BY_PORT.get(port, "unknown")
    return info


async def _tls12_handshake(host: str, port: int, timeout: float):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    except ValueError:
        return None
    return await tls_handshake(host, port, timeout, ctx)
