"""Prediction ledger: log every early call and grade it against CISA KEV.

Each run, every vulnerability in view that is NOT yet in CISA KEV is logged with the
highest priority it has had. Reaching P1 or P2 before KEV is a "call", stamped with the
time and the signals behind it. When CISA later adds the CVE to KEV, the outcome is
recorded. Nothing is backdated: the ledger only knows what the dashboard said at the time.

The ledger is carried run to run through the published site (like history.json).
"""
import datetime as dt
import statistics

RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
FIELDS = ["cve", "first_seen", "best", "flagged", "reasons", "published", "vendor", "product", "platform", "kev_added", "epss_at_flag", "rules"]
I = {f: i for i, f in enumerate(FIELDS)}
KEEP_DAYS = 400  # entries that never reach KEV are dropped after this


def _d(s):
    return dt.date.fromisoformat(s[:10]) if s else None


def reasons_of(r):
    out = []
    if r.get("exploitation") == "active":
        out.append("cisa-active")
    if r.get("exploitation") == "poc":
        out.append("cisa-poc")
    if r.get("weaponized"):
        out.append("weaponized")
    if (r.get("epss") or 0) >= 0.10:
        out.append("epss")
    if (r.get("cvss") or 0) >= 9 and r.get("automatable") == "yes":
        out.append("critical-automatable")
    if r.get("poc_repos") and (r.get("cvss") or 0) >= 9:
        out.append("poc-repos")
    return ",".join(out)


def update(prev, rows, kev_by, stamp, rules_version):
    """Returns the new ledger. prev: previous ledger dict or None.
    'rules' is the scoring-rules version in force when the call was made (or, for an entry
    without a call, when it was first logged)."""
    today = stamp[:10]
    led = {}
    for e in (prev or {}).get("rows", []):
        e = list(e) + [None] * (len(FIELDS) - len(e))
        if e[I["rules"]] is None:
            e[I["rules"]] = "1"  # entries written before versioning were all made under version 1
        led[e[0]] = e
    started = (prev or {}).get("started") or today
    for r in rows:
        c = r["cve"]
        if r["feed"] == "CISA KEV":
            # KEV now: if we never logged it before KEV, record that it happened (for the denominator)
            if c not in led and r.get("published") and r["published"][:10] >= started:
                led[c] = [c, "", "", "", "", r["published"][:10], r.get("vendor", ""), r.get("product", ""), r.get("platform", ""), r.get("kev_added") or "", None, rules_version]
            continue
        e = led.get(c)
        if e is None:
            e = led[c] = [c, r.get("first_seen") or stamp, r["priority"], "", "",
                          (r.get("published") or "")[:10], r.get("vendor", ""), r.get("product", ""), r.get("platform", ""), "", None, rules_version]
        if e[I["kev_added"]]:
            continue
        if not e[I["best"]] or RANK[r["priority"]] < RANK.get(e[I["best"]], 9):
            e[I["best"]] = r["priority"]
        if r["priority"] in ("P1", "P2") and not e[I["flagged"]]:
            e[I["flagged"]] = stamp
            e[I["reasons"]] = reasons_of(r)
            e[I["epss_at_flag"]] = r.get("epss")
            e[I["rules"]] = rules_version
    # outcomes from the whole KEV catalog (a CVE can reach KEV after it left our view)
    for c, e in led.items():
        k = kev_by.get(c)
        if k and not e[I["kev_added"]]:
            e[I["kev_added"]] = k["dateAdded"]
    # prune old non-outcomes
    cut = (dt.date.fromisoformat(today) - dt.timedelta(days=KEEP_DAYS)).isoformat()
    keep = [e for e in led.values() if e[I["kev_added"]] or (e[I["first_seen"]] or e[I["published"]] or today)[:10] >= cut]
    keep.sort(key=lambda e: (e[I["first_seen"]] or e[I["published"]]))
    return {"generated": stamp, "started": started, "fields": FIELDS, "rows": keep}


def classify(e):
    """Outcome class for an entry that reached KEV, or None."""
    kev = e[I["kev_added"]]
    if not kev:
        return None
    if e[I["flagged"]] and e[I["flagged"]][:10] <= kev:
        return "called"
    if e[I["best"]]:
        return "missed"          # in view before KEV, rated P3/P4
    pub = e[I["published"]]
    if pub and pub < kev:
        return "unseen"          # had a window, but screened out of view
    return "no_window"           # confirmed exploited on the day it was disclosed


def metrics(ledger, stamp):
    today = _d(stamp)
    rows = ledger["rows"]
    started = ledger["started"]
    called, missed, unseen, no_window, open_calls, recent = [], [], [], [], [], []
    for e in rows:
        cls = classify(e)
        item = {f: e[I[f]] for f in FIELDS}
        if cls == "called":
            item["lead_days"] = (_d(e[I["kev_added"]]) - _d(e[I["flagged"]])).days
            called.append(item)
        elif cls == "missed":
            missed.append(item)
        elif cls == "unseen":
            unseen.append(item)
        elif cls == "no_window":
            no_window.append(item)
        elif e[I["flagged"]]:
            open_calls.append(item)
        if e[I["flagged"]]:
            recent.append(item)
    graded = len(called) + len(missed) + len(unseen)
    leads = [c["lead_days"] for c in called]
    # precision: calls old enough to judge (30+ days), did they reach KEV within 90 days?
    def matured(e, days=30):
        t = e[I["flagged"]] or e[I["first_seen"]]
        return t and (today - _d(t)).days >= days
    def hit(e):
        t = e[I["flagged"]] or e[I["first_seen"]]
        return bool(e[I["kev_added"]]) and (_d(e[I["kev_added"]]) - _d(t)).days <= 90
    fl = [e for e in rows if e[I["flagged"]] and matured(e)]
    base = [e for e in rows if e[I["best"]] and not e[I["flagged"]] and matured(e)]
    p_rate = sum(map(hit, fl)) / len(fl) if fl else None
    b_rate = sum(map(hit, base)) / len(base) if base else None
    # weekly series of calls and how many of them have reached KEV so far
    weeks = {}
    for e in rows:
        if not e[I["flagged"]]:
            continue
        d = _d(e[I["flagged"]]); wk = (d - dt.timedelta(days=d.weekday())).isoformat()
        w = weeks.setdefault(wk, {"week": wk, "calls": 0, "reached_kev": 0})
        w["calls"] += 1
        w["reached_kev"] += bool(e[I["kev_added"]])
    recent.sort(key=lambda x: x["flagged"], reverse=True)
    for x in recent:
        x["status"] = "reached KEV" if x["kev_added"] else "open"
    by = {}
    for e in rows:
        v = by.setdefault(e[I["rules"]] or "1", {"version": e[I["rules"]] or "1", "calls": 0, "graded": 0, "called": 0, "leads": []})
        v["calls"] += bool(e[I["flagged"]])
        cls = classify(e)
        if cls in ("called", "missed", "unseen"):
            v["graded"] += 1
            if cls == "called":
                v["called"] += 1
                v["leads"].append((_d(e[I["kev_added"]]) - _d(e[I["flagged"]])).days)
    by_rules = []
    for v in sorted(by.values(), key=lambda v: v["version"]):
        leads = v.pop("leads")
        v["recall"] = round(v["called"] / v["graded"], 3) if v["graded"] else None
        v["lead_median"] = statistics.median(leads) if leads else None
        by_rules.append(v)
    return {
        "generated": stamp, "started": started, "by_rules": by_rules,
        "counts": {"logged": sum(1 for e in rows if e[I["best"]]), "calls": sum(1 for e in rows if e[I["flagged"]]),
                   "open_calls": len(open_calls), "kev_events": graded + len(no_window), "graded": graded,
                   "called": len(called), "missed": len(missed), "unseen": len(unseen), "no_window": len(no_window)},
        "recall": round(len(called) / graded, 3) if graded else None,
        "lead_median": statistics.median(leads) if leads else None,
        "lead_max": max(leads) if leads else None,
        "precision": {"matured_calls": len(fl), "rate": round(p_rate, 4) if p_rate is not None else None,
                      "baseline_n": len(base), "baseline_rate": round(b_rate, 4) if b_rate is not None else None,
                      "lift": round(p_rate / b_rate, 1) if p_rate and b_rate else None},
        "called": sorted(called, key=lambda x: x["kev_added"], reverse=True),
        "missed": sorted(missed + unseen, key=lambda x: x["kev_added"], reverse=True),
        "no_window": sorted(no_window, key=lambda x: x["kev_added"], reverse=True)[:50],
        "recent_calls": recent[:60],
        "weeks": sorted(weeks.values(), key=lambda w: w["week"])[-26:],
    }


def annotate(rows, ledger):
    """Adds r['call'] to rows that were called before KEV, or are logged as open calls."""
    led = {e[0]: e for e in ledger["rows"]}
    for r in rows:
        e = led.get(r["cve"])
        if not e or not e[I["flagged"]]:
            continue
        c = {"flagged": e[I["flagged"]], "reasons": e[I["reasons"]].split(",") if e[I["reasons"]] else []}
        if e[I["kev_added"]] and classify(e) == "called":
            c["lead_days"] = (_d(e[I["kev_added"]]) - _d(e[I["flagged"]])).days
        r["call"] = c
