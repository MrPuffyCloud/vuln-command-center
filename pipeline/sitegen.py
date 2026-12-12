"""Light-weight files for the multi-page site.

summary.json  everything the home, threats and platforms pages need (no full row list)
cve/<ID>.json one file per vulnerability for the vulnerability page
platform/<slug>.json one file per platform for the platform pages
"""
import collections as C, datetime as dt, json, os, re

SLIM = ("cve", "title", "vendor", "product", "priority", "cvss", "epss", "exploitation", "weaponized",
        "sla_due", "kev_due", "kev_added", "platform", "feed", "ransomware", "first_seen", "is_new")


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")


def slim(r):
    return {k: r.get(k) for k in SLIM}


def _d(s):
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except Exception:
        return None


def has_fix(r):
    return bool(r.get("fix_version")) or any(f.get("fixed") != "not yet fixed" for f in (r.get("distro_fixes") or []))


def summary(rows, kev_cat, history, changes, watch, stamp):
    today = _d(stamp)
    P = {k: [r for r in rows if r["priority"] == k] for k in ("P1", "P2", "P3", "P4")}
    overdue = [r for r in rows if r["priority"] != "P4" and r.get("sla_due") and r["sla_due"] < today.isoformat()]
    pts = [p for p in (history or {}).get("rows", []) if p.get("date") < today.isoformat()]
    prev = pts[-1] if pts else None
    deltas = {k: (len(P[k]) - prev.get(k.lower(), 0)) if prev else None for k in P}
    deltas["overdue"] = (len(overdue) - prev.get("overdue", 0)) if prev and prev.get("overdue") is not None else None
    # escalations: priority jumps, newly exploited, EPSS jumps, new fixes
    esc = []
    for e in changes.get("new_kev", []):
        esc.append({"cve": e["cve"], "kind": "kev", "badge": "Now exploited", "text": "Added to CISA KEV: " + e["title"][:80]})
    for e in changes.get("escalated", []):
        esc.append({"cve": e["cve"], "kind": "priority", "badge": f"{e['from']} → {e['priority']}", "text": e["title"][:80]})
    for e in changes.get("epss_jumps", []):
        esc.append({"cve": e["cve"], "kind": "epss", "badge": f"EPSS +{round(100 * (e['to'] - e['from']))} pts",
                    "text": f"Exploit probability {round(100 * e['from'])}% → {round(100 * e['to'])}%: " + e["title"][:60]})
    for e in changes.get("new_fix", []):
        esc.append({"cve": e["cve"], "kind": "fix", "badge": "Fix available", "text": "A fixed version is now listed: " + e["title"][:70]})
    top = P["P1"] and sorted(P["P1"], key=lambda r: r.get("sla_due") or "")[:5] or []
    top += sorted(P["P2"], key=lambda r: (-(r.get("epss") or 0), -(r.get("cvss") or 0)))[:8 - len(top)]
    yr = [k for k in kev_cat if _d(k["added"]) and (today - _d(k["added"])).days <= 365]
    vend = C.defaultdict(lambda: {"added": 0, "ransomware": 0})
    for k in yr:
        vend[k["vendor"]]["added"] += 1
        vend[k["vendor"]]["ransomware"] += k.get("ransomware") == "Known"
    vendors = sorted(({"vendor": v, **c} for v, c in vend.items()), key=lambda x: -x["added"])[:10]
    start = today - dt.timedelta(days=today.weekday()) - dt.timedelta(weeks=25)
    weeks = []
    for i in range(26):
        w0 = start + dt.timedelta(weeks=i)
        ks = [k for k in kev_cat if _d(k["added"]) and w0 <= _d(k["added"]) < w0 + dt.timedelta(days=7)]
        weeks.append({"week": w0.isoformat(), "added": len(ks), "ransomware": sum(k.get("ransomware") == "Known" for k in ks)})
    plats = C.OrderedDict()
    for r in rows:
        e = plats.setdefault(r.get("platform") or "Other vendors", {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "total": 0})
        e[r["priority"]] += 1
        e["total"] += 1
    platforms = sorted(({"platform": p, "slug": slug(p), **c} for p, c in plats.items()), key=lambda x: (-x["P1"], -x["P2"], -x["total"]))
    wc = C.Counter()
    for r in rows:
        if r.get("watchlist"):
            t = f"{r.get('vendor', '')} {r.get('product', '')}".lower()
            for w in watch:
                if w in t:
                    wc[w] += 1
    buckets = {k: {"overdue": 0, "d3": 0, "d7": 0, "d30": 0, "later": 0} for k in ("P1", "P2", "P3")}
    for r in rows:
        if r["priority"] == "P4" or not r.get("sla_due"):
            continue
        d = (_d(r["sla_due"]) - today).days
        b = "overdue" if d < 0 else "d3" if d <= 3 else "d7" if d <= 7 else "d30" if d <= 30 else "later"
        buckets[r["priority"]][b] += 1
    p1 = P["P1"]
    return {
        "generated": stamp,
        "counts": {**{k: len(v) for k, v in P.items()}, "overdue": len(overdue), "in_view": len(rows),
                   "kev_7d": sum(1 for r in rows if r.get("kev_added") and (today - _d(r["kev_added"])).days <= 7),
                   "due_7d": sum(1 for r in rows if r.get("kev_due") and 0 <= (_d(r["kev_due"]) - today).days <= 7),
                   "weaponized": sum(bool(r.get("weaponized")) for r in rows),
                   "exploit_code": sum(1 for r in rows if r.get("weaponized") or r.get("poc_repos")),
                   "epss10": sum(1 for r in rows if (r.get("epss") or 0) >= 0.10),
                   "ransomware_p1": sum(1 for r in p1 if r.get("ransomware") == "Known"),
                   "p1_fix_known": sum(1 for r in p1 if has_fix(r)),
                   "new_72h": None},
        "deltas": deltas,
        "escalations": esc[:40],
        "change_counts": changes.get("counts", {}),
        "first_run": changes.get("first_run", False),
        "since": changes.get("since"),
        "top": [slim(r) for r in top],
        "radar": [{"cve": r["cve"], "priority": r["priority"], "cvss": r.get("cvss"), "title": r["title"][:90], "platform": r.get("platform")}
                  for r in rows if r["priority"] in ("P1", "P2")],
        "ticker": [slim(r) for r in sorted(p1, key=lambda r: r.get("kev_added") or "", reverse=True)[:30]],
        "vendors": vendors, "kev_weeks": weeks, "platforms": platforms,
        "watch": wc.most_common(8), "sla": buckets,
        "index": [[r["cve"], r["priority"], r.get("first_seen"), r.get("kev_added") or "", r.get("platform") or "",
                   (r.get("vendor") or "")[:40], (r.get("product") or "")[:40]] for r in rows],
    }


def shards(rows, kev_cat, out_dir, stamp, lib):
    cdir, pdir = os.path.join(out_dir, "cve"), os.path.join(out_dir, "platform")
    os.makedirs(cdir, exist_ok=True)
    os.makedirs(pdir, exist_ok=True)
    for r in rows:
        with open(os.path.join(cdir, r["cve"] + ".json"), "w") as f:
            json.dump({"generated": stamp, "row": r}, f, separators=(",", ":"))
    today = _d(stamp)
    names = {i["id"]: i["name"] for i in lib["items"]}
    byp = C.defaultdict(list)
    for r in rows:
        byp[r.get("platform") or "Other vendors"].append(r)
    kbyp = C.defaultdict(list)
    for k in kev_cat:
        kbyp[k.get("platform") or "Other vendors"].append(k)
    for p in set(byp) | set(kbyp):
        rs, ks = byp.get(p, []), kbyp.get(p, [])
        months = []
        m0 = today.replace(day=1)
        for i in range(11, -1, -1):
            y, m = m0.year, m0.month - i
            while m <= 0:
                m += 12
                y -= 1
            months.append({"month": f"{y}-{m:02d}", "added": sum(1 for k in ks if k["added"][:7] == f"{y}-{m:02d}")})
        cw = C.Counter([r.get("cwe") for r in rs if r.get("cwe")] + [k.get("cwe") for k in ks if k.get("cwe")])
        doc = {"generated": stamp, "platform": p, "slug": slug(p),
               "counts": {k: sum(r["priority"] == k for r in rs) for k in ("P1", "P2", "P3", "P4")},
               "kev_ever": len(ks), "kev_12m": sum(1 for k in ks if _d(k["added"]) and (today - _d(k["added"])).days <= 365),
               "ransomware_ever": sum(k.get("ransomware") == "Known" for k in ks),
               "months": months, "weaknesses": [{"id": c, "name": names.get(c, c), "count": n} for c, n in cw.most_common(8)],
               "vendors": C.Counter(r.get("vendor") for r in rs if r.get("vendor")).most_common(8),
               "rows": [slim(r) for r in sorted(rs, key=lambda r: (r["priority"], -(r.get("priority_score") or 0)))[:80]]}
        with open(os.path.join(pdir, slug(p) + ".json"), "w") as f:
            json.dump(doc, f, separators=(",", ":"))


def add_examples(lib, rows):
    by = C.defaultdict(list)
    for r in sorted(rows, key=lambda r: (r["priority"], -(r.get("cvss") or 0))):
        if r.get("cwe") and len(by[r["cwe"]]) < 3:
            by[r["cwe"]].append({"cve": r["cve"], "title": r["title"][:90], "priority": r["priority"]})
    for it in lib["items"]:
        it["examples"] = by.get(it["id"], [])
    return lib
