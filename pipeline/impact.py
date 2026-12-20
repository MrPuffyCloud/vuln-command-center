"""Impact: who has been hit, and how badly.

Three layers, each fail-soft:
1. Official disclosures
   - SEC 8-K Item 1.05 (material cybersecurity incidents at US public companies), via EDGAR full-text search
   - HHS OCR breach portal (US healthcare breaches affecting 500+ people), read from the portal's results table
2. News: headlines from reputable security outlets and government advisories (RSS/Atom). Only the
   headline, outlet, date and link are published; article text is used in memory only to find CVE IDs.
   Stories about the same event are grouped, and the number of outlets is shown as corroboration.
3. Links: stories that mention a CVE are attached to that CVE, and vendors in KEV are matched in headlines.

Deliberately excluded: ransomware leak-site victim lists (criminals' unverified claims about named
organisations) and any guessing of impact numbers from article text. A scope number is shown only when
it comes from a regulator's record, or when the headline itself states it (labelled as such).
"""
import datetime as dt
import html
import json
import os
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET

BROWSER_UA = {"User-Agent": "Mozilla/5.0 (compatible; VulnCommandCenter/1.0; +https://mrpuffycloud.github.io/vuln-command-center/)",
              "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5"}

FEEDS = [
    # (name, url, kind) kind: news | advisory
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news"),
    ("The Record", "https://therecord.media/feed/", "news"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "news"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "news"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "news"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news"),
    ("CISA advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "advisory"),
    ("UK NCSC", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "advisory"),
    ("Canadian Centre for Cyber Security", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en", "advisory"),
]
KEEP_DAYS = 30
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
INCIDENT_RE = re.compile(r"\b(breach(es|ed)?|hack(s|ed|ers?)?|ransomware attack|cyber ?attack(s|ed)?|attack on|data (leak|theft)|leak(s|ed)?|stolen|steal(s|ing)?|compromis(e|ed|es)|extort(s|ion|ed)?|outage|disrupt(s|ed|ion)|exposed|expos(es|ing) data|notif(y|ies|ying) (customers|patients|users|employees)|discloses? (a )?(breach|incident|cyberattack)|impacted|affected)\b", re.I)
VULN_RE = re.compile(r"\b(vulnerabilit(y|ies)|flaws?|zero[- ]day|0-day|patch(es|ed)?|exploit(s|ed|ation)?|bugs?|rce|security update|fixes)\b|CVE-", re.I)
SCOPE_RE = re.compile(r"(\d[\d,.]*)\s*(million|billion|thousand|m|bn|k)?\s+(people|patients|customers|users|individuals|records|accounts|employees|members|students|residents)\b", re.I)
STOP = set("the a an and or of to in on for with by from at as is are was were be been this that its it new after over into about amid says said report reports via how why what who more than up out off not".split())


def _text(b):
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else (b or "")


def _strip(s):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s or ""))).strip()


def _date(s):
    if not s:
        return None
    s = s.strip()
    try:
        import email.utils
        d = email.utils.parsedate_to_datetime(s)
        if d:
            return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    for f in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z", "%a, %d %b %Y %H:%M %z", "%d %b %Y %H:%M:%S %z"):
        try:
            d = dt.datetime.strptime(s, f)
            return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)
        except ValueError:
            pass
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)
    except ValueError:
        return None


def parse_feed(xml_bytes):
    """RSS 2.0 or Atom -> [{title, link, date(datetime), text}]"""
    root = ET.fromstring(xml_bytes)
    out = []
    strip_ns = lambda t: t.split("}", 1)[-1]
    items = [e for e in root.iter() if strip_ns(e.tag) in ("item", "entry")]
    for it in items:
        f = {}
        for ch in it:
            t = strip_ns(ch.tag)
            if t == "link":
                href = ch.attrib.get("href")
                if href and ch.attrib.get("rel", "alternate") == "alternate":
                    f["link"] = href
                elif (ch.text or "").strip():
                    f.setdefault("link", ch.text.strip())
            elif t in ("title", "pubDate", "published", "updated", "date", "description", "summary", "encoded", "content", "guid"):
                f.setdefault(t, ch.text or "")
        title = _strip(f.get("title", ""))
        link = (f.get("link") or (f.get("guid") if str(f.get("guid", "")).startswith("http") else "") or "").strip()
        d = _date(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date"))
        if title and link.startswith("http") and d:
            out.append({"title": title, "link": link, "date": d,
                        "text": _strip(" ".join(f.get(k, "") for k in ("description", "summary", "encoded", "content")))[:6000]})
    return out


def scope_of(title):
    m = SCOPE_RE.search(title)
    if not m:
        return None
    try:
        n = float(m.group(1).replace(",", ""))
    except ValueError:
        return None
    mult = {"million": 1e6, "m": 1e6, "billion": 1e9, "bn": 1e9, "thousand": 1e3, "k": 1e3}.get((m.group(2) or "").lower(), 1)
    n = int(n * mult)
    return {"count": n, "unit": m.group(3).lower()} if n >= 100 else None


def kind_of(title, source_kind):
    if source_kind == "advisory":
        return "advisory"
    inc, vul = bool(INCIDENT_RE.search(title)), bool(VULN_RE.search(title))
    if inc and not (vul and re.search(r"\b(patch|fixes|flaw|vulnerabilit)", title, re.I)):
        return "incident"
    if vul:
        return "vulnerability"
    return "other"


def tokens(title):
    return {w for w in re.findall(r"[a-z0-9][a-z0-9.-]{2,}", title.lower()) if w not in STOP}


def news(fetch_raw, now, prev_stories):
    """Returns (stories, per-source health)."""
    cut = now - dt.timedelta(days=KEEP_DAYS)
    items, health = [], []
    for name, url, kind in FEEDS:
        b = fetch_raw(url)
        got = []
        if b:
            try:
                got = parse_feed(b)
            except ET.ParseError:
                got = []
        health.append({"source": name, "url": url, "kind": kind, "ok": bool(got), "items": len(got)})
        for g in got:
            if g["date"] >= cut:
                g.update(source=name, source_kind=kind)
                items.append(g)
    # carry forward older articles from the previous run (feeds only hold their latest items)
    seen = {i["link"] for i in items}
    for s in prev_stories or []:
        for a in s.get("articles", []):
            d = _date(a.get("date"))
            if d and d >= cut and a["link"] not in seen:
                seen.add(a["link"])
                items.append({"title": a["title"], "link": a["link"], "date": d, "text": "", "source": a["source"],
                              "source_kind": a.get("source_kind", "news"), "cves": a.get("cves", [])})
    for i in items:
        i["cves"] = sorted({c.upper() for c in CVE_RE.findall(i["title"] + " " + i.get("text", ""))} | set(i.get("cves", [])))
        i["tok"] = tokens(i["title"])
    # group: same CVE, or similar headline within 4 days
    items.sort(key=lambda i: i["date"])
    groups = []
    for i in items:
        best = None
        for g in groups:
            if abs((i["date"] - g["last"]).total_seconds()) > 4 * 86400:
                continue
            shared_cve = set(i["cves"]) & g["cves"] and len(i["cves"]) <= 3
            sim = len(i["tok"] & g["tok"]) / max(1, len(i["tok"] | g["tok"]))
            if shared_cve or sim >= 0.42:
                best = g
                break
        if best is None:
            best = {"items": [], "cves": set(), "tok": set(i["tok"]), "last": i["date"]}
            groups.append(best)
        best["items"].append(i)
        best["cves"] |= set(i["cves"])
        best["tok"] |= i["tok"]
        best["last"] = max(best["last"], i["date"])
    stories = []
    for g in groups:
        arts = sorted(g["items"], key=lambda i: i["date"])
        lead = next((a for a in arts if a["source_kind"] == "advisory"), arts[0])
        kinds = [kind_of(a["title"], a["source_kind"]) for a in arts]
        kind = "advisory" if "advisory" in kinds else "incident" if "incident" in kinds else "vulnerability" if "vulnerability" in kinds else "other"
        scope = next((s for s in (scope_of(a["title"]) for a in arts) if s), None)
        outlets = sorted({a["source"] for a in arts})
        stories.append({
            "id": re.sub(r"[^a-z0-9]+", "-", lead["title"].lower())[:60].strip("-") + "-" + lead["date"].strftime("%m%d"),
            "title": lead["title"], "kind": kind, "first": arts[0]["date"].isoformat(timespec="minutes").replace("+00:00", "Z"),
            "last": arts[-1]["date"].isoformat(timespec="minutes").replace("+00:00", "Z"),
            "outlets": len(outlets), "cves": sorted(g["cves"]), "scope": scope,
            "articles": [{"title": a["title"], "link": a["link"], "source": a["source"], "source_kind": a["source_kind"],
                          "date": a["date"].isoformat(timespec="minutes").replace("+00:00", "Z"), "cves": a["cves"]} for a in arts],
        })
    stories.sort(key=lambda s: s["last"], reverse=True)
    return stories, health


def sec_filings(fetch_json, now, days=120):
    """SEC 8-K / 8-K/A filings with Item 1.05, newest first."""
    start = (now - dt.timedelta(days=days)).date().isoformat()
    ua = {"User-Agent": os.environ.get("SEC_USER_AGENT") or "VulnCommandCenter research (mrpuffycloud.github.io)"}
    out, seen = [], set()
    for frm in (0, 100, 200):
        q = urllib.parse.urlencode({"q": '"Material Cybersecurity Incidents"', "forms": "8-K,8-K/A", "dateRange": "custom", "startdt": start,
                                    "enddt": now.date().isoformat(), "from": frm})
        d = fetch_json("https://efts.sec.gov/LATEST/search-index?" + q, headers=ua)
        hits = ((d or {}).get("hits") or {}).get("hits") or []
        if d is None:
            return None
        if frm == 0 and not hits:
            for label, params in [("plain", {"q": "cybersecurity"}), ("8-K", {"q": "cybersecurity", "forms": "8-K"}),
                                  ("8-K+dates", {"q": "cybersecurity", "forms": "8-K", "dateRange": "custom", "startdt": start, "enddt": now.date().isoformat()}),
                                  ("phrase+8-K", {"q": '"Material Cybersecurity Incidents"', "forms": "8-K"}),
                                  ("category", {"q": '"Material Cybersecurity Incidents"', "category": "custom", "forms": "8-K", "dateRange": "custom", "startdt": start, "enddt": now.date().isoformat()})]:
                dd = fetch_json("https://efts.sec.gov/LATEST/search-index?" + urllib.parse.urlencode(params), headers=ua)
                hh = ((dd or {}).get("hits") or {})
                print(f"   SEC variant {label}: total {(hh.get('total') or {}).get('value')}, keys {list((dd or {}).keys())[:6]}, first {str((hh.get('hits') or [{}])[0])[:300]}")
        if frm == 0:
            tot = ((d.get("hits") or {}).get("total") or {})
            smp = [(h.get("_id"), {k: (h.get("_source") or {}).get(k) for k in ("form", "file_type", "items", "file_date", "root_forms")}) for h in hits[:3]]
            print(f"   SEC search: total {tot}, {len(hits)} hits on page; sample {smp}"[:900])
        for h in hits:
            s = h.get("_source") or {}
            if "1.05" not in (s.get("items") or []) or str(s.get("file_type") or "").upper() not in ("8-K", "8-K/A"):
                continue
            adsh, _, fname = (h.get("_id") or "").partition(":")
            if not adsh or adsh in seen:
                continue
            seen.add(adsh)
            name = (s.get("display_names") or [""])[0]
            m = re.match(r"\s*(.*?)\s+(?:\(([^)]*)\)\s+)?\(CIK\s*(\d+)\)", name)
            company, ticker, cik = (m.group(1), (m.group(2) or "").split(",")[0].strip(), m.group(3)) if m else (name, "", (s.get("ciks") or [""])[0])
            cik_i = str(int(cik)) if str(cik).isdigit() else str(cik)
            out.append({"company": company.strip(), "ticker": ticker, "cik": cik_i, "form": s.get("form") or s.get("file_type") or "8-K",
                        "filed": s.get("file_date") or "", "accession": adsh,
                        "url": f"https://www.sec.gov/Archives/edgar/data/{cik_i}/{adsh.replace('-', '')}/{fname}" if fname else
                               f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik_i}&type=8-K"})
        if len(hits) < 100:
            break
        time.sleep(0.3)
    out.sort(key=lambda r: r["filed"], reverse=True)
    # first filing per company is the initial report; later ones are updates
    firsts = {}
    for r in sorted(out, key=lambda r: r["filed"]):
        r["update"] = r["cik"] in firsts or r["form"].endswith("/A")
        firsts.setdefault(r["cik"], r["filed"])
    return out


HHS_URL = "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf"


def _form_parts(page):
    """(form id, action, fields, body) of the main JSF form (the one with a ViewState), or None."""
    forms = re.findall(r"<form\b([^>]*)>(.*?)</form>", page, re.S | re.I)
    pick = [f for f in forms if re.search(r"csv", f[1], re.I)] or [f for f in forms if "ViewState" in f[1] and "headerNavigation" not in f[0]]
    if not pick:
        return None
    attrs, body = pick[0]
    fid = (re.search(r'\bid="([^"]+)"', attrs) or [None, ""])[1]
    action = html.unescape((re.search(r'\baction="([^"]+)"', attrs) or [None, HHS_URL])[1])
    fields = {}
    for m in re.finditer(r"<input\b([^>]*)>", body, re.I):
        at = m.group(1)
        n = re.search(r'\bname="([^"]+)"', at)
        if not n:
            continue
        t = (re.search(r'\btype="([^"]+)"', at) or [None, "text"])[1].lower()
        if t in ("submit", "button", "image", "checkbox", "radio"):
            continue
        v = re.search(r'\bvalue="([^"]*)"', at)
        fields[n.group(1)] = html.unescape(v.group(1)) if v else ""
    return fid, action, fields, body


def _csv_control(body):
    for m in re.finditer(r"csv", body, re.I):
        win = body[max(0, m.start() - 900):m.start() + 200]
        sp = re.findall(r"(?:addSubmitParam\(\s*'[^']+'\s*,|jsfcljs\([^,]+,)\s*\{\s*'([^']+)'", win)
        if sp:
            return sp[-1]
        ids = re.findall(r"<(?:a|button|input)\b[^>]*\b(?:id|name)=\"([^\"]+)\"", body[max(0, m.start() - 900):m.start() + 1])
        if ids:
            return ids[-1]
    return None


def _hhs_csv(timeout=60):
    """Get the portal's CSV export the way a browser does: open the portal (a new session lands on a
    front page), follow the link for viewing breach reports (never one for filing), then submit the
    report form with the CSV export control. Returns (csv_text, diagnostic)."""
    import http.cookiejar, urllib.request
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    hdr = dict(BROWSER_UA, Accept="text/html,application/xhtml+xml,*/*")
    post = lambda url, fields: op.open(urllib.request.Request(urllib.parse.urljoin(HHS_URL, url), data=urllib.parse.urlencode(fields).encode(),
                                        headers=dict(hdr, **{"Content-Type": "application/x-www-form-urlencoded", "Referer": HHS_URL})), timeout=timeout)
    page = op.open(urllib.request.Request(HHS_URL, headers=hdr), timeout=timeout).read().decode("utf-8", "replace")
    steps = []
    for _ in range(3):
        parts = _form_parts(page)
        if not parts:
            return None, "no JSF form; " + " > ".join(steps)
        fid, action, fields, body = parts
        ctrl = _csv_control(body)
        if ctrl:
            fields[fid] = fid
            fields[ctrl] = ctrl
            r = post(action, fields)
            b = r.read()
            txt = b.decode("utf-8-sig", "replace")
            if "Name of Covered Entity" in txt[:3000]:
                return txt, " > ".join(steps + [f"CSV {len(b)} bytes"])
            if txt.lstrip().startswith("<?xml") or "xml" in (r.headers.get("Content-Type") or ""):
                return txt, " > ".join(steps + [f"XML {len(b)} bytes"])
            return None, " > ".join(steps + [f"export returned {r.headers.get('Content-Type')} {len(b)} bytes (control {ctrl})"])
        # only follow a link whose visible text is about viewing or researching breaches, never filing one
        cand = []
        for m in re.finditer(r"<a\b[^>]*jsfcljs\([^,]+,\s*\{\s*'([^']+)'[^>]*>(.*?)</a>", body, re.S | re.I):
            text = _strip(m.group(2))
            cand.append((m.group(1), text))
        links = [c for c, t in cand if re.search(r"research|view|list|results|under investigation|archive", t, re.I)
                 and not re.search(r"file|submit|report a breach|new report|wizard|addendum|part 2", t, re.I)]
        if not links:
            vid = (re.search(r"viewId='([^']+)'", page) or [None, "?"])[1]
            return None, " > ".join(steps + [f"no CSV control or safe report link on {vid}; links: {cand}"])
        fields[fid] = fid
        fields[links[0]] = links[0]
        page = post(action, fields).read().decode("utf-8", "replace")
        steps.append("followed " + links[0] + " to " + (re.search(r"viewId='([^']+)'", page) or [None, "?"])[1])
    return None, " > ".join(steps + ["gave up after 3 steps"])


def _norm_key(k):
    return re.sub(r"[^a-z]", "", str(k).lower())


def _xml_records(txt):
    """Rows from the portal's XML export: the repeated element whose children include the affected count."""
    root = ET.fromstring(txt.encode("utf-8"))
    best = []
    for parent in root.iter():
        kids = list(parent)
        if not kids:
            continue
        rows = []
        for k in kids:
            ch = list(k)
            d = {c.tag.split("}")[-1]: (c.text or "").strip() for c in ch}
            d.update({a: v for a, v in k.attrib.items()})
            # the organisation's name comes first, under a generated JSF tag name
            if ch and not any("coveredentity" in _norm_key(x) and "type" not in _norm_key(x) for x in d):
                d["Name of Covered Entity"] = (ch[0].text or "").strip()
            if any("individual" in key.lower() or "affected" in key.lower() for key in d):
                rows.append(d)
        if len(rows) > len(best):
            best = rows
    return best


def hhs_breaches(fetch_raw, now, days=90):
    """US healthcare breaches (500+ people) from the HHS OCR breach portal's CSV export."""
    import csv, io
    try:
        txt, diag = _hhs_csv()
    except Exception as e:
        txt, diag = None, f"{type(e).__name__}: {e}"[:200]
    if not txt:
        print("   HHS export:", diag)
        return None
    out = []
    if txt.lstrip().startswith("<"):
        records = _xml_records(txt)
    else:
        records = list(csv.DictReader(io.StringIO(txt)))
    for row in records:
        row = {_norm_key(k): v for k, v in row.items() if k}
        g = lambda *ks: next((str(row[_norm_key(k)]).strip() for k in ks if _norm_key(k) in row and row[_norm_key(k)] is not None), "")
        sub = g("Breach Submission Date")
        try:
            m, d_, y = sub.split("/")
            sub = f"{y}-{int(m):02d}-{int(d_):02d}"
        except ValueError:
            continue
        n = g("Individuals Affected").replace(",", "")
        out.append({"entity": g("Name of Covered Entity"), "state": g("State"), "entity_type": g("Covered Entity Type"),
                    "individuals": int(n) if n.isdigit() else 0, "submitted": sub, "breach_type": g("Type of Breach"),
                    "location": g("Location of Breached Information")})
    cut = (now - dt.timedelta(days=days)).date().isoformat()
    out = [r for r in out if r["submitted"] >= cut and r["entity"]]
    out.sort(key=lambda r: (r["submitted"], r["individuals"]), reverse=True)
    print("   HHS export:", diag, f"{len(out)} rows in {days} days")
    return out


def merge_prev(new, prev, key, date_key, now, days):
    """Keep rows from earlier runs that this run's source page no longer shows."""
    cut = (now - dt.timedelta(days=days)).date().isoformat()
    have = {key(r) for r in new}
    for r in prev or []:
        if key(r) not in have and (r.get(date_key) or "") >= cut:
            new.append(r)
            have.add(key(r))
    return new


def link_vendors(stories, vendor_names):
    """Attach KEV vendor names mentioned in each story's headlines."""
    pats = [(v, re.compile(r"\b" + re.escape(v) + r"\b", re.I)) for v in vendor_names if len(v) >= 4]
    for s in stories:
        heads = " ".join(a["title"] for a in s["articles"])
        s["vendors"] = sorted({v for v, p in pats if p.search(heads)})[:5]


def probe(url, headers):
    """One plain request for the run log: status, size and a short sample, to diagnose a source that yields nothing."""
    import urllib.request, urllib.error
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
            b = r.read()
            return f"HTTP {r.status}, {len(b)} bytes, {b.count(b'<tr')} <tr>, sample: {re.sub(r'[^ -~]', ' ', b[:160].decode('latin-1'))!r}"
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code} {e.reason}"
    except Exception as e:
        return f"{type(e).__name__}: {e}"[:200]


def build(fetch_json, fetch_raw, now, prev, vendor_names):
    notes = []
    stories, health = news(fetch_raw, now, (prev or {}).get("stories"))
    link_vendors(stories, vendor_names)
    ok = sum(h["ok"] for h in health)
    down = ", ".join(h["source"] for h in health if not h["ok"])
    for h in health:
        if not h["ok"]:
            print(f"   Feed probe {h['source']}:", probe(h["url"], BROWSER_UA))
    notes.append(f"News feeds: {ok} of {len(health)} reachable, {sum(s['outlets'] for s in stories)} articles in {len(stories)} stories (30 days)"
                 + (f"; no items from {down}" if down else ""))
    sec = sec_filings(fetch_json, now)
    if sec is None:
        sec = [r for r in ((prev or {}).get("sec") or [])]
        notes.append("SEC EDGAR: unreachable this run (showing previous filings)")
        print("   SEC probe:", probe("https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K",
                                      {"User-Agent": os.environ.get("SEC_USER_AGENT") or "VulnCommandCenter research (mrpuffycloud.github.io)"}))
    else:
        notes.append(f"SEC EDGAR: {len(sec)} Item 1.05 cybersecurity filings in 120 days")
    hhs = hhs_breaches(fetch_raw, now)
    if hhs is None:
        hhs = (prev or {}).get("hhs") or []
        notes.append("HHS breach portal: unreachable this run (showing previous rows)")
    else:
        fresh = len(hhs)
        hhs = merge_prev(hhs, (prev or {}).get("hhs"), lambda r: (r["entity"], r["submitted"]), "submitted", now, 90)
        notes.append(f"HHS breach portal: {fresh} reports read, {len(hhs)} in 90 days")
    health += [{"source": "SEC EDGAR (8-K Item 1.05)", "url": "https://www.sec.gov/edgar/search/", "kind": "disclosure", "ok": "unreachable" not in notes[1], "items": len(sec)},
               {"source": "HHS OCR breach portal", "url": HHS_URL, "kind": "disclosure", "ok": "unreachable" not in notes[2], "items": len(hhs)}]
    gen = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    return {"generated": gen, "stories": stories, "sec": sec, "hhs": hhs, "sources": health}, notes


def annotate_rows(rows, imp, limit=5):
    """r['news'] = latest stories naming this CVE (title, link, source, date, outlets)."""
    by = {}
    for s in imp["stories"]:
        for c in s["cves"]:
            by.setdefault(c, []).append(s)
    for r in rows:
        ss = by.get(r["cve"])
        if ss:
            r["news"] = [{"title": s["title"], "link": s["articles"][0]["link"], "source": s["articles"][0]["source"],
                          "date": s["last"], "outlets": s["outlets"], "kind": s["kind"]} for s in ss[:limit]]
