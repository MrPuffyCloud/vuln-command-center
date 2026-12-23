"""National cyber agency alerts: which agencies have warned about each exploited vulnerability, and when.

The reference point is the date CISA added the CVE to its Known Exploited Vulnerabilities catalog.
For every other agency we record the first public alert or advisory that names the CVE.
Only CVEs that are in the KEV catalog are kept, so the state stays small.

Sources (all public, no keys):
  CCCS (Canada)  alerts & advisories RSS            CVE numbers in the feed text
  NCSC (UK)      all-content RSS                    feed text, news pages fetched
  CERT-EU        security advisories RSS            advisory pages fetched
  BSI (Germany)  CERT-Bund WID CSAF ROLIE index     CVE numbers listed per advisory
  CERT-FR        alerts RSS + advisories RSS        feed text, advisory pages fetched
  JPCERT/CC      alerts RSS (Japanese)              titles, alert pages fetched
Australia's ACSC is not included: cyber.gov.au does not answer requests from GitHub's servers.
"""
import datetime as dt
import json
import re

from impact import parse_feed, _date, BROWSER_UA

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
AGENCIES = [
    # id, name, short label, country (ISO alpha-2), home page
    ("cisa", "CISA", "CISA", "US", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    ("cccs", "Canadian Centre for Cyber Security", "CCCS", "CA", "https://www.cyber.gc.ca/en/alerts-advisories"),
    ("ncsc", "NCSC (UK)", "NCSC", "GB", "https://www.ncsc.gov.uk/section/keep-up-to-date/threat-reports"),
    ("certeu", "CERT-EU", "CERT-EU", "EU", "https://cert.europa.eu/publications/security-advisories"),
    ("bsi", "BSI (Germany)", "BSI", "DE", "https://wid.cert-bund.de/portal/wid/kurzinformationen"),
    ("certfr", "CERT-FR", "CERT-FR", "FR", "https://www.cert.ssi.gouv.fr/"),
    ("jpcert", "JPCERT/CC", "JPCERT", "JP", "https://www.jpcert.or.jp/at/"),
]
# (agency, url, page_rule): page_rule decides which items without CVEs in their text get their page fetched
FEEDS = [
    ("cccs", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en", None),
    ("ncsc", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "/news/"),
    ("certeu", "https://cert.europa.eu/publications/security-advisories-rss", "/security-advisories/"),
    ("certfr", "https://www.cert.ssi.gouv.fr/alerte/feed/", "/alerte/"),
    ("certfr", "https://www.cert.ssi.gouv.fr/avis/feed/", "/avis/"),
    ("jpcert", "https://www.jpcert.or.jp/rss/jpcert.rdf", "/at/"),
]
BSI_ROLIE = "https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json"
PAGE_BUDGET = 45          # page fetches per agency per run (pages are cached, so this only limits backfill)
PAGE_CACHE_MAX = 900
WINDOW_DAYS = 120         # KEV additions shown
STATS_DAYS = 90
BEFORE_MAX_DAYS = 365     # an alert this long before the KEV date still counts as "warned before CISA"


def _iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def _record(seen, ag, cve, when, ref, url):
    cur = seen.setdefault(ag, {}).get(cve)
    if cur is None or when < cur["date"]:
        seen[ag][cve] = {"date": when, "ref": ref[:160], "url": url}


def _jp_alert(link, title):
    """JPCERT feed mixes alerts (/at/) with weekly reports and other news; keep alerts only."""
    return "/at/" in link and title.startswith("注意喚起")


def collect(fetch_raw, prev, kev_ids, now):
    seen = prev.get("seen") or {}
    pages = prev.get("pages") or {}
    health, budget = {}, {}
    for ag, url, rule in FEEDS:
        raw = fetch_raw(url)
        if not raw:
            health[ag] = health.get(ag) or f"feed unreachable ({url.split('/')[2]})"
            continue
        try:
            items = parse_feed(raw)
        except Exception as e:  # malformed feed: skip it this run
            health[ag] = f"feed unreadable: {type(e).__name__}"
            continue
        n_found = 0
        for it in items:
            if ag == "jpcert" and not _jp_alert(it["link"], it["title"]):
                continue
            ids = {m.upper() for m in CVE_RE.findall(it["title"] + " " + it["text"])}
            if not ids and rule and rule in it["link"]:
                if it["link"] in pages:
                    ids = set(pages[it["link"]]["cves"])
                elif budget.get(ag, 0) < PAGE_BUDGET:
                    budget[ag] = budget.get(ag, 0) + 1
                    body = fetch_raw(it["link"])
                    if body is not None:
                        found = sorted({m.upper() for m in CVE_RE.findall(body.decode("utf-8", "replace"))})
                        pages[it["link"]] = {"cves": found, "at": _iso(now)}
                        ids = set(found)
            for c in ids & kev_ids:
                _record(seen, ag, c, _iso(it["date"]), it["title"], it["link"])
                n_found += 1
        health[ag] = "ok" if ag not in health or health[ag] == "ok" else health[ag]
        health[ag + "_items"] = health.get(ag + "_items", 0) + len(items)
    # BSI: one large index (all CERT-Bund advisories since 2022) with the CVE numbers of each advisory
    raw = fetch_raw(BSI_ROLIE)
    try:
        ents = json.loads(raw)["feed"]["entry"] if raw else []
        for e in ents:
            cves = {c.get("term", "").upper() for c in e.get("category", []) if "cve.org" in c.get("scheme", "")}
            hit = cves & kev_ids
            if not hit:
                continue
            when = _date(e.get("published") or e.get("updated"))
            if not when:
                continue
            link = next((l.get("href") for l in e.get("link", []) if l.get("rel") == "self"), "")
            name = (e.get("id") or link.rsplit("/", 1)[-1].replace(".json", "")).upper()
            ref = (e.get("title") or name)
            portal = "https://wid.cert-bund.de/portal/wid/securityadvisory?name=" + name.replace("WID-SEC-W-", "WID-SEC-")
            for c in hit:
                _record(seen, "bsi", c, _iso(when), ref, portal)
        health["bsi"] = "ok" if ents else "index unreachable"
        health["bsi_items"] = len(ents)
    except Exception as e:
        health["bsi"] = f"index unreadable: {type(e).__name__}"
    if len(pages) > PAGE_CACHE_MAX:
        pages = dict(sorted(pages.items(), key=lambda kv: kv[1].get("at", ""))[-PAGE_CACHE_MAX:])
    return seen, pages, health


def view(seen, kev_rows, now, since):
    """Per-CVE spread for KEV additions in the window, plus agency statistics."""
    today = now.date()
    by_cve = {}
    for r in kev_rows:
        try:
            added = dt.date.fromisoformat(r["dateAdded"])
        except (KeyError, ValueError):
            continue
        if (today - added).days > WINDOW_DAYS:
            continue
        al = {"cisa": {"date": r["dateAdded"] + "T00:00Z", "lag": 0, "ref": "Added to the Known Exploited Vulnerabilities catalog",
                       "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}}
        for ag, *_ in AGENCIES[1:]:
            s = (seen.get(ag) or {}).get(r["cveID"])
            if not s:
                continue
            lag = (dt.date.fromisoformat(s["date"][:10]) - added).days
            if lag < -BEFORE_MAX_DAYS:
                continue
            al[ag] = {"date": s["date"], "lag": lag, "ref": s["ref"], "url": s["url"]}
        by_cve[r["cveID"]] = {"cve": r["cveID"], "added": r["dateAdded"], "vendor": r.get("vendorProject", ""),
                              "product": r.get("product", ""), "name": r.get("vulnerabilityName", ""),
                              "ransomware": r.get("knownRansomwareCampaignUse") == "Known", "alerts": al}
    cves = sorted(by_cve.values(), key=lambda x: (x["added"], x["cve"]), reverse=True)
    stats = []
    recent = [c for c in cves if (today - dt.date.fromisoformat(c["added"])).days <= STATS_DAYS]
    for ag, name, short, cc, home in AGENCIES[1:]:
        lags = sorted(c["alerts"][ag]["lag"] for c in recent if ag in c["alerts"])
        med = None
        if lags:
            m = len(lags) // 2
            med = lags[m] if len(lags) % 2 else (lags[m - 1] + lags[m]) / 2
        stats.append({"id": ag, "warned": len(lags), "of": len(recent), "median_lag": med,
                      "before": sum(1 for x in lags if x < 0), "same_day": sum(1 for x in lags if x == 0)})
    return {"cves": cves, "stats": stats, "stats_days": STATS_DAYS, "window_days": WINDOW_DAYS}


def build(fetch_raw, prev, kev, stamp, now):
    """prev is the previous alerts_state.json. Returns (alerts.json view, alerts_state.json, note)."""
    kev_rows = kev["vulnerabilities"]
    kev_ids = {v["cveID"] for v in kev_rows}
    prev = prev or {}
    since = prev.get("since") or stamp[:10]
    try:
        seen, pages, health = collect(fetch_raw, prev, kev_ids, now)
    except Exception as e:  # never let this optional layer stop the refresh
        seen, pages, health = prev.get("seen") or {}, prev.get("pages") or {}, {"error": f"{type(e).__name__}: {e}"[:200]}
    v = view(seen, kev_rows, now, since)
    ok = [a for a in (x[0] for x in AGENCIES[1:]) if health.get(a) == "ok"]
    out = {"generated": stamp, "since": since, "status": "ok" if ok else "error", "health": health,
           "agencies": [{"id": a, "name": n, "short": s, "country": c, "home": h} for a, n, s, c, h in AGENCIES],
           **v}
    st = {"generated": stamp, "since": since, "seen": seen, "pages": pages}
    tot = sum(len(x) for x in seen.values())
    note = f"Agency alerts: {len(ok)}/{len(AGENCIES) - 1} sources ok, {tot} agency-CVE alerts on exploited vulnerabilities, " \
           f"{len(v['cves'])} CVEs added in {WINDOW_DAYS} days"
    print(note, json.dumps({k: health[k] for k in sorted(health)}))
    return out, st, note
