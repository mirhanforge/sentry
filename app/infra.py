"""Fleet infra health issues computed from the metrics table.

Owner-directed thresholds (2026-12-08):
  - sustained high temps: a sensor averaging >= 85°C over the last hour
  - disk pressure: max filesystem usage >= 80%
  - sustained load: CPU or RAM averaging > 80% over the last two hours

Pure read — safe to call on every dashboard load.
"""
from __future__ import annotations

import json
import time

TEMP_C = 85.0          # sensor 1h average at/above -> issue
TEMP_HIGH_C = 95.0     # sensor 1h average at/above -> high severity
TEMP_WINDOW = 3600.0   # "sustained" window for temperatures
TEMP_BUCKET = 300      # one sample per 5-minute bucket
DISK_PCT = 80.0        # current max filesystem usage at/above -> issue
DISK_HIGH_PCT = 92.0
LOAD_PCT = 80.0        # 2h average strictly above -> issue
LOAD_HIGH_PCT = 92.0
LOAD_WINDOW = 7200.0   # "sustained" window for CPU/RAM


def infra_issues(db) -> list[dict]:
    """Fleet infra issues: [{kind, system, value, detail, severity}].

    kind is one of temp/disk/cpu/mem; severity is high/warn. Sorted
    high-severity first. Empty list when everything is within limits.
    """
    now = time.time()
    rows = db.infra_rows(now - LOAD_WINDOW, now - TEMP_WINDOW, TEMP_BUCKET)
    names = {s["id"]: s["name"] for s in db.list_systems()}
    issues: list[dict] = []

    def sev(value: float, high: float) -> str:
        return "high" if value >= high else "warn"

    # Disk: current max-filesystem usage
    for r in rows["latest"]:
        v = r.get("disk_pct")
        if v is not None and v >= DISK_PCT:
            issues.append({"kind": "disk",
                           "system": names.get(r["system_id"], r["system_id"]),
                           "value": round(v, 1),
                           "detail": f"disk {v:.0f}% full (threshold ≥{DISK_PCT:.0f}%)",
                           "severity": sev(v, DISK_HIGH_PCT)})

    # CPU / RAM: sustained 2h averages
    for r in rows["load"]:
        name = names.get(r["system_id"], r["system_id"])
        for field, label, kind in (("cpu_avg", "CPU", "cpu"),
                                   ("mem_avg", "RAM", "mem")):
            v = r.get(field)
            if v is not None and v > LOAD_PCT:
                issues.append({"kind": kind, "system": name,
                               "value": round(v, 1),
                               "detail": f"{label} {v:.1f}% average over 2h "
                                         f"(threshold >{LOAD_PCT:.0f}%)",
                               "severity": sev(v, LOAD_HIGH_PCT)})

    # Temperatures: per-sensor averages over 5-minute buckets in the last hour
    agg: dict[tuple, list[float]] = {}
    for r in rows["temps"]:
        for s in json.loads(r.get("sensors") or "[]"):
            c = s.get("c")
            if c is None:
                continue
            agg.setdefault((r["system_id"], s.get("name", "?")), []).append(float(c))
    for (sid, sensor), vals in agg.items():
        if len(vals) < 2:
            continue  # a single blip is not "consistent"
        avg = sum(vals) / len(vals)
        if avg >= TEMP_C:
            issues.append({"kind": "temp", "system": names.get(sid, sid),
                           "value": round(avg, 1),
                           "detail": f"{sensor} {avg:.0f}°C average over 1h "
                                     f"(threshold ≥{TEMP_C:.0f}°C)",
                           "severity": sev(avg, TEMP_HIGH_C)})

    issues.sort(key=lambda i: (i["severity"] != "high", -i["value"]))
    return issues