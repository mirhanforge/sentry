"""Probe Sentry DB: systems, creds, scans, smart snapshots (read-only)."""
import json, sqlite3

conn = sqlite3.connect("data/sentry.db")
conn.row_factory = sqlite3.Row

print("== systems ==")
for r in conn.execute("SELECT id,name,host,port,status,enabled,os_name FROM systems ORDER BY added_at"):
    print(dict(r))

print("== credentials ==")
for r in conn.execute("SELECT id,name,type,host_pattern,port,username FROM credentials"):
    print(dict(r))

print("== latest scans ==")
for r in conn.execute("SELECT id,name,status,started_at,hosts_count,findings_count FROM scans ORDER BY started_at DESC LIMIT 5"):
    print(dict(r))

print("== latest scan hosts (sev counts) ==")
row = conn.execute("SELECT id FROM scans WHERE status='completed' ORDER BY finished_at DESC LIMIT 1").fetchone()
if row:
    sid = row["id"]
    print("scan:", sid)
    for r in conn.execute("SELECT address,status,open_ports,critical,high,medium,low,info FROM hosts WHERE scan_id=? ORDER BY address", (sid,)):
        print(dict(r))
    print("== findings sev summary of latest scan ==")
    for r in conn.execute("SELECT severity,COUNT(*) c FROM findings WHERE scan_id=? GROUP BY severity", (sid,)):
        print(dict(r))

print("== smart snapshots (latest per system) ==")
for r in conn.execute("""SELECT system_id, ts, data FROM smart_snapshots s
                         WHERE id IN (SELECT MAX(id) FROM smart_snapshots GROUP BY system_id)"""):
    d = json.loads(r["data"])
    disks = d.get("disks", [])
    summary = [{"name": x.get("name"), "smart": x.get("smart"), "health": x.get("health"),
                "attrs_sample": {a.get("name"): a.get("raw_i") for a in (x.get("attrs") or [])[:60]
                                  if a.get("name") in ("Reallocated_Sector_Ct", "Current_Pending_Sector", "Offline_Uncorrectable", "Wear_Leveling_Count", "Power_On_Hours")}}
               for x in disks]
    print(r["system_id"], r["ts"], json.dumps(summary)[:600])

print("== docker snapshots ==")
for r in conn.execute("SELECT system_id,ts,daemon,version FROM system_docker"):
    print(dict(r))