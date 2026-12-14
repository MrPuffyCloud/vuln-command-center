"""Vendor league table from the CISA KEV catalog plus CVE publication dates.

Facts only, all from public records:
- how many of a vendor's vulnerabilities CISA has confirmed exploited (all time, 24 and 12 months)
- how fast exploitation was confirmed after public disclosure, and how often it came at or before disclosure
- how many are linked to ransomware campaigns
- repeat weakness types and how many products are affected
Patch release dates are not in the free feeds, so patch speed is deliberately not measured.

CVE publication dates for KEV entries are cached run to run (kev_published.json), so
only new KEV entries need a lookup.
"""
import collections
import datetime as dt
import statistics
from concurrent.futures import ThreadPoolExecutor

TIMING_FROM = "2022-01-01"  # KEV launched Nov 2021 with a backlog of old CVEs; time-to-exploit uses later disclosures only


def published_dates(kev_ids, prev_cache, rows, fetch, url_of, cap=2500):
    """Returns ({cve: 'YYYY-MM-DD' or ''}, note)."""
    cache = dict((prev_cache or {}).get("map", {}))
    for r in rows:
        if r.get("published"):
            cache[r["cve"]] = r["published"][:10]
    todo = [c for c in kev_ids if c not in cache][:cap]
    if todo:
        def one(c):
            rec = fetch(url_of(c), tries=2)
            if not rec:
                return c, None
            return c, ((rec.get("cveMetadata") or {}).get("datePublished") or "")[:10]
        with ThreadPoolExecutor(32) as ex:
            for c, d in ex.map(one, todo):
                if d is not None:
                    cache[c] = d
    known = sum(1 for c in kev_ids if cache.get(c))
    return cache, f"KEV publication dates: {known} of {len(kev_ids)} known ({len(todo)} looked up)"


def league(cat, pub, stamp, platform_of=None):
    today = dt.date.fromisoformat(stamp[:10])
    d12 = (today - dt.timedelta(days=365)).isoformat()
    d24 = (today - dt.timedelta(days=730)).isoformat()
    groups = collections.defaultdict(list)
    names = collections.defaultdict(collections.Counter)
    for k in cat:
        key = " ".join(k["vendor"].split()).casefold()
        groups[key].append(k)
        names[key][" ".join(k["vendor"].split())] += 1
    out = []
    for key, items in groups.items():
        if len(items) < 2:
            continue
        timing = []
        for k in items:
            p = pub.get(k["cve"])
            if p and p >= TIMING_FROM:
                timing.append((dt.date.fromisoformat(k["added"]) - dt.date.fromisoformat(p)).days)
        n12 = sum(1 for k in items if k["added"] >= d12)
        prior12 = sum(1 for k in items if d24 <= k["added"] < d12)
        cwes = collections.Counter(k["cwe"] for k in items if k.get("cwe"))
        top_cwe, top_n = (cwes.most_common(1)[0] if cwes else ("", 0))
        prods = collections.Counter(k["product"] for k in items)
        plats = collections.Counter(k.get("platform") or "" for k in items)
        recent = sorted((k for k in items if k["added"] >= d24), key=lambda k: k["added"], reverse=True)
        out.append({
            "vendor": names[key].most_common(1)[0][0],
            "platform": plats.most_common(1)[0][0],
            "kev_total": len(items), "kev_24m": sum(1 for k in items if k["added"] >= d24), "kev_12m": n12, "kev_prior_12m": prior12,
            "ransomware": sum(1 for k in items if k.get("ransomware") == "Known"),
            "timed": len(timing),
            "median_days": statistics.median(timing) if timing else None,
            "at_disclosure": sum(1 for t in timing if t <= 0),
            "within_7d": sum(1 for t in timing if t <= 7),
            "products": len(prods), "top_product": prods.most_common(1)[0][0],
            "top_cwe": top_cwe, "top_cwe_n": top_n, "repeat_cwes": sum(1 for _, n in cwes.items() if n >= 3),
            "first_added": min(k["added"] for k in items), "last_added": max(k["added"] for k in items),
            "recent": [[k["cve"], k["product"], k["added"], k.get("ransomware") == "Known", k.get("cwe") or "",
                        (dt.date.fromisoformat(k["added"]) - dt.date.fromisoformat(pub[k["cve"]])).days if pub.get(k["cve"]) else None]
                       for k in recent[:40]],
        })
    out.sort(key=lambda v: (-v["kev_24m"], -v["kev_total"], v["vendor"]))
    timed_all = [(dt.date.fromisoformat(k["added"]) - dt.date.fromisoformat(pub[k["cve"]])).days
                 for k in cat if pub.get(k["cve"]) and pub[k["cve"]] >= TIMING_FROM]
    return {"generated": stamp, "timing_from": TIMING_FROM,
            "overall": {"vendors": len(groups), "kev": len(cat), "timed": len(timed_all),
                        "median_days": statistics.median(timed_all) if timed_all else None,
                        "at_disclosure": sum(1 for t in timed_all if t <= 0), "within_7d": sum(1 for t in timed_all if t <= 7)},
            "rows": out}
