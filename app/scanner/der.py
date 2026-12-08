"""Minimal X.509 DER parsing (no third-party deps) for certificate findings."""
from __future__ import annotations

from datetime import datetime, timezone


def _read_len(data: bytes, pos: int) -> tuple[int, int]:
    """Return (length, new_pos) for a DER length field."""
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    n = first & 0x7F
    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """Walk DER elements in [start, end): returns (tag, content_start, content_end)."""
    out: list[tuple[int, int, int]] = []
    pos = start
    while pos < end:
        tag = data[pos]
        length, cstart = _read_len(data, pos + 1)
        cend = cstart + length
        if cend > end:
            break
        out.append((tag, cstart, cend))
        pos = cend
    return out


def _decode_oid(data: bytes, start: int, end: int) -> str:
    parts: list[int] = []
    first = data[start]
    parts.append(first // 40)
    parts.append(first % 40)
    acc = 0
    for b in data[start + 1:end]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(map(str, parts))


def _collect_strings(data: bytes, start: int, end: int, out: list[str]) -> None:
    for tag, cs, ce in children(data, start, end):
        if tag in (0x0C, 0x13, 0x16, 0x17, 0x18, 0x1E):  # printable-ish string tags
            out.append(data[cs:ce].decode("utf-8", "replace"))
        elif tag in (0x30, 0x31):
            _collect_strings(data, cs, ce, out)


def _name(data: bytes, cs: int, ce: int) -> str:
    strings: list[str] = []
    _collect_strings(data, cs, ce, strings)
    return ", ".join(strings)


def _parse_time(tag: int, raw: str) -> datetime | None:
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            d = datetime.strptime(raw.rstrip("Z"), "%y%m%d%H%M%S")
            return d.replace(tzinfo=timezone.utc)
        d = datetime.strptime(raw.rstrip("Z").split(".")[0], "%Y%m%d%H%M%S")
        return d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_certificate(der: bytes) -> dict:
    """Extract subject, issuer and validity from a DER-encoded X.509 certificate."""
    info: dict = {}
    try:
        top = children(der, 0, len(der))
        cert_children = children(der, top[0][1], top[0][2])
        tbs_tag, tbs_cs, tbs_ce = cert_children[0]
        fields = children(der, tbs_cs, tbs_ce)
        idx = 0
        if fields and fields[0][0] == 0xA0:  # explicit version
            idx = 1
        # After an optional [0] version, fields are: serial, alg, issuer,
        # validity, subject, spki, [3] extensions
        issuer_idx, validity_idx, subject_idx = idx + 2, idx + 3, idx + 4
        if len(fields) > subject_idx:
            info["issuer"] = _name(der, *fields[issuer_idx][1:])
            info["subject"] = _name(der, *fields[subject_idx][1:])
        if len(fields) > validity_idx:
            vtag, vcs, vce = fields[validity_idx]
            times = children(der, vcs, vce)
            if len(times) == 2:
                nb = _parse_time(times[0][0], der[times[0][1]:times[0][2]].decode("ascii", "ignore"))
                na = _parse_time(times[1][0], der[times[1][1]:times[1][2]].decode("ascii", "ignore"))
                if nb:
                    info["not_before"] = nb.isoformat()
                if na:
                    info["not_after"] = na.isoformat()
    except (IndexError, ValueError):
        pass
    return info
