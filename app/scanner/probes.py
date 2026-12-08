"""Active configuration checks (non-intrusive: handshake/config level only).

These are the equivalent of Nessus's non-credentialed config checks: they
negotiate protocols and read responses; they never send exploit payloads.
Each probe returns an evidence string (or dict of plugin_id -> evidence)
when an issue is detected, otherwise None.
"""
from __future__ import annotations

import asyncio
import ssl
import struct

from .services import http_request

# ---------------------------------------------------------------------------
# TLS / certificate checks
# ---------------------------------------------------------------------------

_PROTO_MAP = {
    "SSLv3": (ssl.TLSVersion.SSLv3, "SEN-3001"),
    "TLSv1.0": (ssl.TLSVersion.TLSv1, "SEN-3002"),
    "TLSv1.1": (ssl.TLSVersion.TLSv1_1, "SEN-3002"),
}


def _ctx_for_version(version) -> ssl.SSLContext | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None  # protocol not buildable in this OpenSSL
    return ctx


async def tls_protocols(host: str, port: int, timeout: float, svc=None):
    found: dict[str, str] = {}
    for label, (version, plugin_id) in _PROTO_MAP.items():
        ctx = _ctx_for_version(version)
        if ctx is None:
            continue
        ssl_obj = await _handshake(host, port, timeout, ctx)
        if ssl_obj:
            found.setdefault(plugin_id, "")
            found[plugin_id] += f"{label} negotiated with {ssl_obj.cipher()[0]}; "
    return {k: v.strip("; ") for k, v in found.items()} or None


_WEAK_CIPHER_GROUPS = {
    "NULL": "aNULL:@SECLEVEL=0",
    "EXPORT": "EXPORT:@SECLEVEL=0",
    "DES/3DES": "DES-CBC3-SHA:DES-CBC-CBC:@SECLEVEL=0",
    "RC4": "RC4:@SECLEVEL=0",
}


async def tls_weak_ciphers(host: str, port: int, timeout: float, svc=None):
    weak: list[str] = []
    for label, spec in _WEAK_CIPHER_GROUPS.items():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # TLS1.3 suites are never weak
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers(spec)
        except (ssl.SSLError, ValueError):
            continue
        ssl_obj = await _handshake(host, port, timeout, ctx)
        if not ssl_obj or not ssl_obj.cipher():
            continue
        name = ssl_obj.cipher()[0]
        acceptable = {
            "NULL": "NULL" in name,
            "EXPORT": "EXP" in name,
            "DES/3DES": "DES" in name,
            "RC4": "RC4" in name,
        }[label]
        if acceptable:
            weak.append(f"{label} accepted ({name})")
    return "; ".join(weak) if weak else None


async def cert_status(host: str, port: int, timeout: float, svc=None):
    import datetime

    from .der import parse_certificate
    from .services import _tls12_handshake

    ssl_obj = await _tls12_handshake(host, port, timeout) or await _handshake(
        host, port, timeout, None)
    if not ssl_obj:
        return None
    try:
        der = ssl_obj.getpeercert(binary_form=True)
    except Exception:
        der = None
    cert = parse_certificate(der) if der else {}
    evidence: list[str] = []
    plugin = "SEN-3004"
    subject = cert.get("subject", "")
    issuer = cert.get("issuer", "")
    if subject and subject == issuer:
        evidence.append(f"self-signed certificate (subject == issuer: {subject})")
    not_after = cert.get("not_after", "")
    if not_after:
        try:
            dt = datetime.datetime.fromisoformat(not_after)
            days = (dt - datetime.datetime.now(datetime.timezone.utc)).days
            if days < 0:
                plugin = "SEN-3005"
                evidence.append(f"certificate EXPIRED {-days} days ago ({not_after})")
            elif days <= 21:
                evidence.append(f"certificate expires in {days} days ({not_after})")
        except ValueError:
            pass
    if not evidence:
        # Verify using a strict context to detect untrusted chains
        ctx = ssl.create_default_context()
        try:
            r, w = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx), timeout
            )
            w.close()
        except ssl.SSLCertVerificationError as exc:
            if not (hasattr(exc, "verify_code") and exc.verify_code in (18, 19, 21)):
                msg = getattr(exc, "verify_message", None) or str(exc)
                evidence.append(f"certificate not trusted: {msg}")
        except Exception:
            return None
    if evidence:
        return {plugin: "; ".join(evidence)}
    return None


async def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext | None):
    from .services import tls_handshake
    return await tls_handshake(host, port, timeout, ctx)


# ---------------------------------------------------------------------------
# FTP anonymous login
# ---------------------------------------------------------------------------

async def ftp_anon(host: str, port: int, timeout: float, svc=None):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        await _read_until(reader, timeout, b"220")
        writer.write(b"USER anonymous\r\n")
        await writer.drain()
        r1 = await _read_until(reader, timeout)
        writer.write(b"PASS sentry@localhost\r\n")
        await writer.drain()
        r2 = await _read_until(reader, timeout)
        writer.close()
        if b"230" in r2:
            return f"Anonymous FTP login accepted. Server response: {r2.decode('latin-1', 'replace').strip()}"
        return None
    except Exception:
        return None


async def _read_until(reader, timeout: float, marker: bytes | None = None) -> bytes:
    try:
        data = await asyncio.wait_for(reader.read(2048), timeout)
    except (asyncio.TimeoutError, OSError):
        data = b""
    del marker
    return data


# ---------------------------------------------------------------------------
# SMBv1 negotiation
# ---------------------------------------------------------------------------

_SMB1_NEGOTIATE = (
    b"\x00\x00\x00\x85\xffSMBW\x00\x00\x00\x00\x18\x01\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\xff\xff\x00\x00\x00\x62\x00\x02\x00\x03\x00\x04\x00\x06"
    b"\x00\x02\x00\x00\x02\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00"
)


async def smb1_negotiate(host: str, port: int, timeout: float, svc=None):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        writer.write(_SMB1_NEGOTIATE)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout)
        writer.close()
        if b"\xffSMB" in data[:8]:
            dialects = "NT LM 0.12 accepted (SMBv1 response received)"
            return dialects
        return None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SNMP community string
# ---------------------------------------------------------------------------

def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = []
        while True:
            chunk.insert(0, p & 0x7F)
            p >>= 7
            if p == 0:
                break
        for i in range(len(chunk) - 1):
            chunk[i] |= 0x80
        body.extend(chunk)
    return _ber_tlv(0x06, bytes(body))


async def snmp_public(host: str, port: int, timeout: float, svc=None):
    """SNMPv2c GetRequest for sysDescr.0 with the 'public' community."""
    pdu = _ber_tlv(0xA0, _ber_tlv(0x02, b"\x00\x00\x00\x01")
                   + _ber_tlv(0x02, b"\x00") + _ber_tlv(0x02, b"\x00")
                   + _ber_tlv(0x30, _ber_tlv(0x30, _ber_oid("1.3.6.1.2.1.1.1.0")
                                             + _ber_tlv(0x05, b""))))
    msg = _ber_tlv(0x30, _ber_tlv(0x02, b"\x01") + _ber_tlv(0x04, b"public") + pdu)
    loop = asyncio.get_running_loop()
    fut: asyncio.Future = loop.create_future()

    class _H(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not fut.done():
                fut.set_result(data)

    try:
        transport, _ = await asyncio.wait_for(
            loop.create_datagram_endpoint(_H, remote_addr=(host, port)), 2)
        transport.sendto(msg)
        data = await asyncio.wait_for(fut, timeout)
        transport.close()
    except Exception:
        return None
    if not data or data[0] != 0x30:
        return None
    # Extract first printable OCTET STRING (the sysDescr value) as evidence
    pos = 0
    while pos < len(data) - 2:
        if data[pos] == 0x04:
            ln, cs = _ber_len_at(data, pos + 1)
            val = data[cs:cs + ln]
            if val and all(32 <= b < 127 for b in val[:40]) and len(val) > 3:
                return ("SNMP 'public' community readable. sysDescr: "
                        + val.decode("latin-1", "replace")[:200])
        pos += 1
    return "SNMP responded to 'public' community request"


def _ber_len_at(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    return int.from_bytes(data[pos + 1:pos + 1 + n], "big"), pos + 1 + n


# ---------------------------------------------------------------------------
# Data services exposed without authentication
# ---------------------------------------------------------------------------

async def redis_unauth(host: str, port: int, timeout: float, svc=None):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        writer.write(b"PING\r\n")
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(64), timeout)
        evidence = None
        if reply.startswith(b"+PONG"):
            writer.write(b"INFO server\r\n")
            await writer.drain()
            info = await asyncio.wait_for(reader.read(2048), timeout)
            text = info.decode("latin-1", "replace")
            version = ""
            for line in text.splitlines():
                if line.startswith("redis_version:"):
                    version = line.split(":", 1)[1].strip()
            evidence = f"Redis accepts unauthenticated commands (PING -> +PONG). redis_version={version or 'unknown'}"
        writer.close()
        return evidence
    except Exception:
        return None


async def docker_api(host: str, port: int, timeout: float, svc=None):
    resp = await http_request(host, port, "/version", timeout=timeout + 2)
    if resp and resp.get("status") == 200 and ("ApiVersion" in resp.get("body_sample", "")
                                               or "Version" in resp.get("body_sample", "")):
        return f"Unauthenticated Docker API. {resp['body_sample'][:220]}"
    return None


async def k8s_anon(host: str, port: int, timeout: float, svc=None):
    resp = await http_request(host, port, "/version", timeout=timeout + 2, tls=True)
    if resp and resp.get("status") == 200 and "gitVersion" in resp.get("body_sample", ""):
        return f"Kubernetes API allows anonymous /version. {resp['body_sample'][:220]}"
    return None


async def memcached_unauth(host: str, port: int, timeout: float, svc=None):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        writer.write(b"version\r\n")
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(128), timeout)
        writer.close()
        if reply.startswith(b"VERSION"):
            return f"Memcached reachable without auth: {reply.decode('latin-1', 'replace').strip()}"
        return None
    except Exception:
        return None


async def elasticsearch_open(host: str, port: int, timeout: float, svc=None):
    resp = await http_request(host, port, "/", timeout=timeout + 2)
    if resp and resp.get("status") == 200 and '"version"' in resp.get("body_sample", ""):
        return f"Elasticsearch reachable without auth: {resp['body_sample'][:220]}"
    return None


# ---------------------------------------------------------------------------
# HTTP misconfiguration probes
# ---------------------------------------------------------------------------

from .services import TLS_PORTS


def _wants_tls(svc, port: int) -> bool:
    return bool(svc and getattr(svc, "tls", None)) or port in TLS_PORTS


async def _http_get(host: str, port: int, timeout: float, svc,
                    path: str = "/", method: str = "GET"):
    """TLS-aware HTTP request: try the transport the service negotiation indicated,
    then fall back to the other one."""
    order = (True, False) if _wants_tls(svc, port) else (False, True)
    for tls in order:
        resp = await http_request(host, port, path, method=method, timeout=timeout, tls=tls)
        if resp:
            return resp
    return None


async def http_methods(host: str, port: int, timeout: float, svc=None):
    resp = await _http_get(host, port, timeout + 2, svc, method="OPTIONS")
    if not resp:
        return None
    allow = (resp["headers"].get("allow", "") + "," + resp["headers"].get("public", "")).upper()
    found = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow]
    if "TRACE" in found:
        return {
            "SEN-6003": f"TRACE enabled (XST risk). Allow: {allow.strip(',')}",
        }
    if found:
        return {"SEN-6003": f"Dangerous methods enabled: {', '.join(found)}"}
    return None


async def dir_listing(host: str, port: int, timeout: float, svc=None):
    resp = await _http_get(host, port, timeout + 2, svc)
    if resp:
        body = resp.get("body_sample", "")
        if "Index of /" in body or "Directory listing for" in body:
            return f"Autoindex on /. Sample: {body[:200]}"
    return None


async def http_headers(host: str, port: int, timeout: float, svc=None):
    resp = await _http_get(host, port, timeout + 2, svc)
    if not resp:
        return None
    missing = []
    h = resp["headers"]
    if resp.get("tls") and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    if "x-frame-options" not in h and "content-security-policy" not in h:
        missing.append("X-Frame-Options/CSP")
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options")
    if missing:
        return f"Missing response headers: {', '.join(missing)}"
    return None


PROBES = {
    "tls_protocols": tls_protocols,
    "tls_weak_ciphers": tls_weak_ciphers,
    "cert_status": cert_status,
    "ftp_anon": ftp_anon,
    "smb1_negotiate": smb1_negotiate,
    "snmp_public": snmp_public,
    "redis_unauth": redis_unauth,
    "docker_api": docker_api,
    "k8s_anon": k8s_anon,
    "memcached_unauth": memcached_unauth,
    "elasticsearch_open": elasticsearch_open,
    "http_methods": http_methods,
    "dir_listing": dir_listing,
    "http_headers": http_headers,
}
