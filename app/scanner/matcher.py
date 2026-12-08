"""Signature matching: version comparison and banner/plugin evaluation."""
from __future__ import annotations

import re

from .services import ServiceInfo


def norm_version(v: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", v)]


def cmp_versions(a: str, b: str) -> int:
    ta, tb = norm_version(a), norm_version(b)
    size = max(len(ta), len(tb))
    ta += [0] * (size - len(ta))
    tb += [0] * (size - len(tb))
    return (ta > tb) - (ta < tb)


def match_banner_plugin(plugin: dict, svc: ServiceInfo) -> str | None:
    """Return evidence when a banner signature matches this service, else None."""
    spec = plugin["detection"]

    services = spec.get("service")
    if services:
        wanted = {services} if isinstance(services, str) else set(services)
        if svc.service not in wanted:
            return None
    ports = spec.get("ports")
    if ports and svc.port not in ports:
        return None

    regex = spec.get("regex")
    if not regex:
        return None
    m = re.search(regex, svc.banner or "", re.I)
    if not m:
        return None

    evidence = (svc.banner or "")[:300]
    below, above = spec.get("below"), spec.get("above")
    if below or above:
        group = spec.get("group", 1)
        if m.lastindex is None or m.lastindex < group:
            return None
        version = m.group(group)
        if below and cmp_versions(version, below) >= 0:
            return None
        if above and cmp_versions(version, above) <= 0:
            return None
        evidence = f"{evidence} (detected version {version})"
    return evidence or "pattern match"
