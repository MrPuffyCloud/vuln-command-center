"""Run-to-run state: what changed since the last sync, remediation deadlines and history.

The previous run's published files are passed in (the workflow downloads them from the
live site), so no data is ever committed to the repository.
"""
import datetime as dt, json, os

RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
SLA_DAYS = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}


def load_prev(prev_dir, name):
    if not prev_dir:
        return None
    try:
        with open(os.path.join(prev_dir, name)) as f:
            return json.load(f)
    except Exception:
        return None


def apply_state(rows, prev_vulns, stamp):
    """Adds first_seen, is_new, sla_start, sla_due to each row; returns the changes document."""
    prev_rows = {r["cve"]: r for r in (prev_vulns or {}).get("rows", [])}
    prev_gen = (prev_vulns or {}).get("generated")
    new, escalated, new_kev, epss_jumps, new_fix = [], [], [], [], []
    hasfix = lambda x: bool(x.get("fix_version")) or any(f.get("fixed") != "not yet fixed" for f in (x.get("distro_fixes") or []))
    for r in rows:
        p = prev_rows.get(r["cve"])
        r["first_seen"] = (p or {}).get("first_seen") or stamp
        r["is_new"] = bool(prev_rows) and p is None
        if r["is_new"]:
            new.append(r["cve"])
        elif p and RANK.get(r["priority"], 9) < RANK.get(p.get("priority"), 9):
            escalated.append({"cve": r["cve"], "from": p.get("priority"), "to": r["priority"]})
        if prev_rows and r.get("kev_added") and not (p or {}).get("kev_added"):
            new_kev.append(r["cve"])
        if p and p.get("epss") is not None and r.get("epss") is not None and r["epss"] - p["epss"] >= 0.10:
            epss_jumps.append({"cve": r["cve"], "from": p["epss"], "to": r["epss"]})
        if p and hasfix(r) and not hasfix(p):
            new_fix.append(r["cve"])
        # remediation deadline: CISA's due date for KEV entries, else priority SLA from disclosure
        start = r.get("kev_added") or (r.get("published") or stamp)[:10]
        r["sla_start"] = start
        if r.get("kev_due"):
            r["sla_due"] = r["kev_due"]
        else:
            d = dt.date.fromisoformat(start[:10]) + dt.timedelta(days=SLA_DAYS.get(r["priority"], 90))
            r["sla_due"] = d.isoformat()
    cur = {r["cve"] for r in rows}
    gone = [c for c in prev_rows if c not in cur]
    by = {r["cve"]: r for r in rows}
    brief = lambda c: {"cve": c, "priority": by[c]["priority"], "title": by[c]["title"][:120],
                       "platform": by[c].get("platform", ""), "cvss": by[c].get("cvss")}
    order = lambda cs: sorted(cs, key=lambda c: (RANK.get(by[c]["priority"], 9), -(by[c].get("cvss") or 0)))
    return {
        "since": prev_gen,
        "generated": stamp,
        "first_run": not prev_rows,
        "counts": {"new": len(new), "escalated": len(escalated), "new_kev": len(new_kev), "aged_out": len(gone),
                   "epss_jumps": len(epss_jumps), "new_fix": len(new_fix)},
        "epss_jumps": [dict(brief(e["cve"]), **{"from": e["from"], "to": e["to"]}) for e in sorted(epss_jumps, key=lambda e: e["from"] - e["to"])][:30],
        "new_fix": [brief(c) for c in order(new_fix)][:30],
        "new_kev": [brief(c) for c in order(new_kev)][:50],
        "escalated": [dict(brief(e["cve"]), **{"from": e["from"]}) for e in escalated][:50],
        "new": [brief(c) for c in order(new)][:100],
    }


def update_history(prev_history, rows, intake, stamp):
    """One point per UTC day (the latest run of the day wins); keeps 400 days."""
    today = stamp[:10]
    pts = [p for p in (prev_history or {}).get("rows", []) if p.get("date") != today]
    days_to_kev = sorted(
        (dt.date.fromisoformat(r["kev_added"]) - dt.date.fromisoformat(r["published"][:10])).days
        for r in rows if r.get("kev_added") and r.get("published"))
    med = days_to_kev[len(days_to_kev) // 2] if days_to_kev else None
    overdue = sum(1 for r in rows if r.get("sla_due") and r["sla_due"] < today)
    pt = {"date": today,
          "p1": sum(r["priority"] == "P1" for r in rows), "p2": sum(r["priority"] == "P2" for r in rows),
          "p3": sum(r["priority"] == "P3" for r in rows), "p4": sum(r["priority"] == "P4" for r in rows),
          "weaponized": sum(bool(r.get("weaponized")) for r in rows),
          "new_72h": sum(int(i.get("total", 0)) for i in intake),
          "overdue": overdue, "median_days_to_kev": med}
    pts.append(pt)
    pts.sort(key=lambda p: p["date"])
    return {"generated": stamp, "rows": pts[-400:]}
