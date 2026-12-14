#!/usr/bin/env python3
"""Validation gate: decide whether a fresh build is fit to publish.

usage: validate.py NEW_DIR PREV_DIR
Exit 0: publish NEW_DIR. Exit 1: problems found (printed); the workflow then publishes
the previous data marked stale and fails the run, so GitHub emails the owner.
"""
import datetime as dt, json, os, sys

new_dir, prev_dir = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
REQUIRED = ["vulns.json", "kev_catalog.json", "intake.json", "feed_health.json", "changes.json", "history.json", "status.json",
            "insights.json", "brief.json", "briefs.json", "weaknesses.json", "summary.json", "ledger.json", "track.json",
            "vendors.json", "kev_published.json", "rules.json"]
NO_ROWS = ("status.json", "changes.json", "brief.json", "weaknesses.json", "summary.json", "track.json", "kev_published.json", "rules.json")
problems = []


def load(d, n):
    try:
        with open(os.path.join(d, n)) as f:
            return json.load(f)
    except Exception as e:
        return e


new = {}
for n in REQUIRED:
    j = load(new_dir, n)
    if isinstance(j, Exception) or not isinstance(j, dict) or ("rows" not in j and n not in NO_ROWS):
        problems.append(f"{n}: missing or unreadable ({j if isinstance(j, Exception) else 'bad shape'})")
    new[n] = j

if not problems:
    rows = new["vulns.json"]["rows"]
    kev = new["kev_catalog.json"]["rows"]
    if len(rows) < 50:
        problems.append(f"vulns.json has only {len(rows)} rows")
    if len(kev) < 1000:
        problems.append(f"kev_catalog.json has only {len(kev)} rows")
    if not new["intake.json"]["rows"]:
        problems.append("intake.json is empty")
    bad = [r.get("cve") for r in rows if not str(r.get("cve", "")).startswith("CVE-") or r.get("priority") not in ("P1", "P2", "P3", "P4")]
    if bad:
        problems.append(f"{len(bad)} malformed rows, e.g. {bad[:3]}")
    try:
        gen = dt.datetime.fromisoformat(new["vulns.json"]["generated"].replace("Z", "+00:00"))
        if dt.datetime.now(dt.timezone.utc) - gen > dt.timedelta(hours=1):
            problems.append(f"generated time {gen} is not fresh")
    except Exception:
        problems.append("vulns.json has no valid generated time")
    # Volume checks. New-CVE volume swings with weekends and holidays, so it is compared with the
    # recent daily pattern, not with the previous run. KEV coverage is checked against the catalog itself.
    gen_day = new["vulns.json"]["generated"][:10]
    k30 = (dt.date.fromisoformat(gen_day) - dt.timedelta(days=30)).isoformat()
    kev_recent = sum(1 for k in kev if k.get("added", "") >= k30)
    kev_view = sum(1 for r in rows if r.get("feed") == "CISA KEV")
    if kev_view < 0.9 * kev_recent:
        problems.append(f"only {kev_view} of {kev_recent} KEV entries from the last 30 days are in view")
    new72 = ((new["status.json"].get("counts") or {}).get("new_records_72h"))
    past = sorted(p["new_72h"] for p in new["history.json"]["rows"][-15:] if p.get("date") != gen_day and p.get("new_72h"))
    if isinstance(new72, int) and len(past) >= 5:
        med = past[len(past) // 2]
        if new72 < 0.25 * med:
            problems.append(f"new CVE records in 72h ({new72}) are under a quarter of the recent median ({med})")
    elif isinstance(new72, int) and new72 < 25:
        problems.append(f"only {new72} new CVE records in 72h")
    pk = load(prev_dir, "kev_catalog.json") if prev_dir else None
    if isinstance(pk, dict) and pk.get("rows") and len(kev) < len(pk["rows"]) - 25:
        problems.append(f"KEV catalog shrank from {len(pk['rows'])} to {len(kev)}")

    # The prediction ledger can't be rebuilt, so never publish one that lost its history.
    ps = load(prev_dir, "status.json") if prev_dir else None
    pl = (ps.get("ledger") or {}) if isinstance(ps, dict) else {}
    nl = new["ledger.json"]
    if pl.get("entries"):
        if pl.get("started") and nl.get("started") != pl["started"]:
            problems.append(f"prediction ledger restarted ({pl['started']} -> {nl.get('started')}); previous ledger was not loaded")
        elif len(nl["rows"]) < 0.8 * pl["entries"]:
            problems.append(f"prediction ledger shrank from {pl['entries']} to {len(nl['rows'])} entries")
    if len(new["vendors.json"]["rows"]) < 50:
        problems.append(f"vendors.json has only {len(new['vendors.json']['rows'])} vendors")

if problems:
    print("VALIDATION FAILED:")
    for p in problems:
        print(" -", p)
    sys.exit(1)
print(f"Validation passed: {len(new['vulns.json']['rows'])} vulnerabilities, {len(new['kev_catalog.json']['rows'])} KEV entries")
