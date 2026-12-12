"""Learning and engagement outputs: lifecycle timelines, insight cards, the 60-second brief,
the weekly brief archive, the RSS feed and the weakness library with live counts.

Everything here is computed from data the pipeline already has; no external calls.
"""
import collections as C, datetime as dt, json, os, re
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))


def _d(s):
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except Exception:
        return None


def add_timelines(rows):
    """Adds r['timeline']: ordered, dated lifecycle events for each vulnerability."""
    for r in rows:
        ev = []
        add = lambda d, k, t: ev.append({"d": str(d)[:10], "k": k, "t": t}) if d else None
        add(r.get("reserved"), "reserved", "CVE ID reserved by " + (r.get("assigner") or "the CNA"))
        add(r.get("published"), "published", "Publicly disclosed in the CVE List")
        add(r.get("cisa_triaged"), "triaged", "CISA triage, latest update (SSVC exploitation: " + (r.get("exploitation") or "unknown") + ")")
        if r.get("poc_first"):
            add(r["poc_first"], "poc", f"First public proof of concept on GitHub ({r.get('poc_repos', 0)} repo{'s' if r.get('poc_repos', 0) != 1 else ''} so far)")
        add(r.get("kev_added"), "kev", "Confirmed exploited: added to CISA KEV")
        add(r.get("kev_due"), "due", "CISA remediation deadline")
        ev.sort(key=lambda e: e["d"])
        r["timeline"] = ev


def weakness_library(rows, kev_cat, stamp):
    lib = json.load(open(os.path.join(HERE, "knowledge", "weaknesses.json")))
    view = C.Counter(r.get("cwe") for r in rows if r.get("cwe"))
    kev = C.Counter(k.get("cwe") for k in kev_cat if k.get("cwe"))
    for it in lib["items"]:
        it["in_view"] = view.get(it["id"], 0)
        it["kev_all_time"] = kev.get(it["id"], 0)
    covered = sum(view[i["id"]] for i in lib["items"])
    lib["coverage_pct"] = round(100 * covered / max(1, sum(view.values())))
    lib["generated"] = stamp
    return lib


def insights(rows, kev_cat, lib, stamp):
    today = _d(stamp)
    names = {i["id"]: i["name"] for i in lib["items"]}
    out = []
    yr = [k for k in kev_cat if _d(k["added"]) and (today - _d(k["added"])).days <= 365]
    if yr:
        edge = sum(1 for k in yr if k.get("platform") == "Network & edge devices")
        out.append({"id": "edge", "value": f"{round(100 * edge / len(yr))}%", "title": "Edge devices under fire",
                    "text": f"{edge} of the {len(yr)} vulnerabilities CISA confirmed exploited in the last 12 months were in firewalls, VPNs, routers and similar edge devices. They sit on the internet by design and often lack endpoint security.",
                    "link": "platform.html?p=network-edge-devices"})
        rw = sum(1 for k in yr if k.get("ransomware") == "Known")
        out.append({"id": "ransom", "value": f"{round(100 * rw / len(yr))}%", "title": "Ransomware's share",
                    "text": f"{rw} of the last 12 months' KEV additions are known to be used in ransomware campaigns. CISA flags these so defenders can patch them first.",
                    "link": "about.html"})
    lags = sorted((_d(r["kev_added"]) - _d(r["published"])).days for r in rows if r.get("kev_added") and r.get("published") and _d(r["published"]))
    if lags:
        med = lags[len(lags) // 2]
        old = sum(1 for x in lags if x > 365)
        out.append({"id": "lag", "value": f"{med} days", "title": "Disclosure to exploitation",
                    "text": f"Median time from public disclosure to confirmed exploitation for this month's KEV additions. {old} of {len(lags)} were more than a year old when added: old vulnerabilities keep getting exploited.",
                    "link": "learn.html"})
    new = [r for r in rows if r["feed"] == "CVE List"]
    cw = C.Counter(r.get("cwe") for r in new if r.get("cwe"))
    if cw:
        top, n = cw.most_common(1)[0]
        out.append({"id": "cwe", "value": names.get(top, top), "title": "Weakness of the week",
                    "text": f"The most common weakness type in newly published high-priority records ({n} records). Open the explainer to see what it is and how it's fixed.",
                    "link": f"learn.html#{top}"})
    pocs = sorted(((_d(r["poc_first"]) - _d(r["published"])).days, r["cve"]) for r in rows
                  if r.get("poc_first") and r.get("published") and _d(r["poc_first"]) and _d(r["published"]))
    pocs = [p for p in pocs if p[0] >= 0]
    if pocs:
        out.append({"id": "poc", "value": f"{pocs[0][0]} days", "title": "Fastest public exploit",
                    "text": f"{pocs[0][1]} had public proof-of-concept code on GitHub {pocs[0][0]} day(s) after disclosure. {len(pocs)} vulnerabilities in view have public PoCs.",
                    "link": f"cve.html?id={pocs[0][1]}"})
    if new:
        uns = sum(1 for r in new if r.get("cvss") is None)
        out.append({"id": "unscored", "value": f"{round(100 * uns / len(new))}%", "title": "Published without a score",
                    "text": f"{uns} newly published records in view have no severity score yet. Since 2026 NIST no longer routinely adds its own scores, so priority here comes from exploitation signals instead.",
                    "link": "learn.html#scores"})
        cna = C.Counter(r.get("assigner") for r in new if r.get("assigner"))
        if cna:
            nm, n = cna.most_common(1)[0]
            out.append({"id": "cna", "value": nm, "title": "Busiest CVE assigner",
                        "text": f"{n} of the newly published records in view came from this CVE Numbering Authority (CNA). CNAs are the organisations allowed to assign CVE IDs, usually vendors or research groups.",
                        "link": "learn.html#cna"})
    return {"generated": stamp, "rows": out}


def _week(d):
    y, w, _ = d.isocalendar()
    return f"{y}-W{w:02d}"


def brief(rows, changes, ins, lib, stamp):
    today = _d(stamp)
    names = {i["id"]: i["name"] for i in lib["items"]}
    p1 = [r for r in rows if r["priority"] == "P1"]
    kev_week = sorted((r for r in rows if r.get("kev_added") and (today - _d(r["kev_added"])).days <= 7),
                      key=lambda r: r["kev_added"], reverse=True)
    due_week = [r for r in rows if r.get("kev_due") and 0 <= (_d(r["kev_due"]) - today).days <= 7]
    overdue = [r for r in rows if r["priority"] != "P4" and r.get("sla_due") and r["sla_due"] < today.isoformat()]
    weap_new = sorted((r for r in rows if r.get("weaponized") and r["feed"] == "CVE List"), key=lambda r: -(r.get("cvss") or 0))
    plat = C.Counter(r.get("platform") for r in p1 if r.get("platform") and r.get("platform") != "Other vendors")
    label = lambda r: (r["product"] if r["product"].lower().startswith(r["vendor"].lower()) else f"{r['vendor']} {r['product']}").strip()
    items = []
    if kev_week:
        items.append({"tag": "Newly exploited", "text": f"CISA confirmed {len(kev_week)} more vulnerabilities exploited in the last 7 days, including " +
                      "; ".join(label(r) for r in kev_week[:3]) + ".", "link": "queue.html?feed=kev"})
    if due_week:
        items.append({"tag": "Deadlines", "text": f"{len(due_week)} CISA remediation deadlines fall in the next 7 days; {len(overdue)} items are already past their deadline.",
                      "link": "queue.html?flag=overdue"})
    if weap_new:
        r = weap_new[0]
        n = len(weap_new)
        items.append({"tag": "Exploit code", "text": f"{n} newly published vulnerabilit{'ies' if n != 1 else 'y'} already {'have' if n != 1 else 'has'} public exploit code. Highest severity: {label(r)} ({r['cve']}, CVSS {r.get('cvss') or 'unscored'}).",
                      "link": f"cve.html?id={r['cve']}"})
    if plat:
        pn, n = plat.most_common(1)[0]
        items.append({"tag": "Under pressure", "text": f"{pn} is the named platform with the most actively exploited vulnerabilities in view ({n}).",
                      "link": "platform.html?p=" + slug(pn)})
    cw = next((i for i in ins["rows"] if i["id"] == "cwe"), None)
    if cw:
        items.append({"tag": "Learn", "text": f"Weakness of the week: {cw['value']}. Two-minute explainer on what it is and how it's fixed.", "link": cw["link"]})
    c = changes.get("counts", {})
    headline = (f"{len(p1)} vulnerabilities are being exploited; {len(overdue)} are past their deadline."
                if p1 else "No actively exploited vulnerabilities in view.")
    if not changes.get("first_run") and (c.get("new_kev") or c.get("escalated")):
        headline += f" Since the last sync: {c.get('new_kev', 0)} newly exploited, {c.get('escalated', 0)} escalated."
    return {"date": today.isoformat(), "week": _week(today), "generated": stamp, "headline": headline, "items": items,
            "stats": {"p1": len(p1), "overdue": len(overdue), "kev_7d": len(kev_week), "due_7d": len(due_week),
                      "weaponized_new": len(weap_new), "in_view": len(rows)}}


def update_archive(prev, b):
    """One entry per ISO week; the latest run of the week replaces it. Keeps 104 weeks."""
    wk = [w for w in (prev or {}).get("rows", []) if w.get("week") != b["week"]]
    wk.append({k: b[k] for k in ("week", "date", "generated", "headline", "items", "stats")})
    wk.sort(key=lambda w: w["week"], reverse=True)
    return {"generated": b["generated"], "rows": wk[:104]}


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")


def rss(rows, archive, site_url, stamp):
    site = site_url.rstrip("/") + "/"
    rfc = lambda d: dt.datetime.fromisoformat(str(d)[:10]).strftime("%a, %d %b %Y 12:00:00 +0000")
    items = []
    for w in archive["rows"][:12]:
        body = " ".join(f"[{i['tag']}] {i['text']}" for i in w["items"])
        items.append((w["date"], f"Weekly brief {w['week']}: {w['headline']}", site + f"briefings.html#{w['week']}", body, "brief-" + w["week"]))
    for r in sorted((r for r in rows if r.get("kev_added")), key=lambda r: r["kev_added"], reverse=True)[:40]:
        items.append((r["kev_added"], f"Exploited: {r['cve']} {r['title']}", site + f"cve.html?id={r['cve']}",
                      f"{r['action']} Platform: {r.get('platform', '')}. CISA due {r.get('kev_due', '')}.", "kev-" + r["cve"]))
    items.sort(key=lambda x: x[0], reverse=True)
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>',
           "<title>Vulnerability command center</title>", f"<link>{escape(site)}</link>",
           f'<atom:link href="{escape(site)}feed.xml" rel="self" type="application/rss+xml"/>',
           "<description>Newly exploited vulnerabilities (CISA KEV) and the weekly brief.</description>",
           f"<lastBuildDate>{dt.datetime.fromisoformat(stamp.replace('Z', '+00:00')).strftime('%a, %d %b %Y %H:%M:%S +0000')}</lastBuildDate>"]
    for d, t, link, desc, gid in items[:50]:
        out.append(f"<item><title>{escape(t)}</title><link>{escape(link)}</link><guid isPermaLink=\"false\">{escape(gid)}</guid>"
                   f"<pubDate>{rfc(d)}</pubDate><description>{escape(desc)}</description></item>")
    out.append("</channel></rss>")
    return "\n".join(out)
