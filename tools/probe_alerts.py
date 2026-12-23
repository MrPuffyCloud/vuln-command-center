import re, urllib.request, json, sys, time
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
def get(u, t=60, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"):
    t0 = time.time()
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": ua, "Accept": "*/*"}), timeout=t) as r:
        b = r.read(); return r.status, r.headers.get("content-type", ""), b, round(time.time() - t0, 1)
try:
    s, ct, b, dt = get("https://wid.cert-bund.de/.well-known/csaf/provider-metadata.json")
    pm = json.loads(b); print("BSI PM", s, json.dumps(pm.get("distributions"))[:600])
    for u in ["https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json"]:
        if True:
            s, ct, b, dt = get(u); feed = json.loads(b); ents = feed["feed"]["entry"]
            print("BSI ROLIE", u, len(b), "entries", len(ents), json.dumps(ents[0])[:700])
            print("  updated range", ents[0].get("updated"), ents[-1].get("updated"), "dt", dt)
            ents.sort(key=lambda e: e.get("updated",""), reverse=True)
            for e in ents[:3]:
                link = next(l["href"] for l in e["link"] if l.get("rel") == "self")
                s, ct, b2, dt = get(link); doc = json.loads(b2)
                cves = sorted({v.get("cve") for v in doc.get("vulnerabilities", []) if v.get("cve")})
                print("  doc", link[-60:], len(b2), "bytes", doc["document"]["tracking"].get("initial_release_date"), doc["document"]["title"][:60], "cves", len(cves), cves[:3])
except Exception as e: print("BSI FAIL", repr(e)[:300])
