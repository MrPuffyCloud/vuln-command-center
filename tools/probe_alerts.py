import re, urllib.request, json, sys, time
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
def get(u, t=60, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"):
    t0 = time.time()
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": ua, "Accept": "*/*"}), timeout=t) as r:
        b = r.read(); return r.status, r.headers.get("content-type", ""), b, round(time.time() - t0, 1)
for u in ["https://www.cyber.gov.au/rss/alerts", "https://www.cyber.gov.au/rss/advisories", "https://www.cyber.gov.au/", "https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories"]:
    try:
        s, ct, b, dt = get(u, 90); print("ACSC", s, ct[:30], len(b), dt, "s", u, "cves", len(set(CVE.findall(b.decode('utf-8','replace')))), b[:200])
    except Exception as e: print("ACSC FAIL", u, repr(e)[:150])
    sys.stdout.flush()
try:
    s, ct, b, dt = get("https://wid.cert-bund.de/.well-known/csaf/provider-metadata.json")
    pm = json.loads(b); print("BSI PM", s, json.dumps(pm.get("distributions"))[:600])
    for d in pm.get("distributions", []):
        for f in (d.get("rolie") or {}).get("feeds", []):
            u = f["url"]; s, ct, b, dt = get(u); feed = json.loads(b); ents = feed["feed"]["entry"]
            print("BSI ROLIE", u, len(b), "entries", len(ents), json.dumps(ents[0])[:700])
            for e in ents[:3]:
                link = next(l["href"] for l in e["link"] if l.get("rel") == "self")
                s, ct, b2, dt = get(link); doc = json.loads(b2)
                cves = sorted({v.get("cve") for v in doc.get("vulnerabilities", []) if v.get("cve")})
                print("  doc", link[-60:], len(b2), "bytes", doc["document"]["tracking"].get("initial_release_date"), doc["document"]["title"][:60], "cves", len(cves), cves[:3])
except Exception as e: print("BSI FAIL", repr(e)[:300])
