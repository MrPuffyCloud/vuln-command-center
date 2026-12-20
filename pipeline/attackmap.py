"""Global attack map data from Cloudflare Radar (free API, CC BY-NC 4.0).

For network-layer (DDoS, "l3") and application-layer ("l7") attacks, and for 1, 7 and 28 days:
- top origin -> target country pairs, as a share of all attacks Cloudflare mitigated, with the previous
  period for comparison ("control"), so each route has a trend
- top origin countries and top target countries
plus a daily attack-volume series for the "attack level" (today against the 28-day median).

Origin is where the attack traffic came from (client IP location); target is the attacked site's billing
country. Neither says who is behind an attack. Needs CLOUDFLARE_RADAR_TOKEN (Account > Radar > Read).
"""
import json
import os
import statistics
import urllib.parse
import urllib.request
import urllib.error

API = "https://api.cloudflare.com/client/v4/radar/attacks/"
LAYERS = {"l3": ("layer3", "Network (DDoS)"), "l7": ("layer7", "Web application")}
RANGES = ("1d", "7d", "28d")


def _get(path, params, token):
    q = urllib.parse.urlencode(params, doseq=True)
    req = urllib.request.Request(API + path + "?" + q, headers={"Authorization": "Bearer " + token, "Accept": "application/json",
                                                                 "User-Agent": "VulnCommandCenter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            d = json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read()[:300].decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {e.code} on {path}: {body}")
    if not d.get("success", True):
        raise RuntimeError(f"{path}: {d.get('errors')}")
    return d.get("result") or {}


def _f(v):
    try:
        return round(float(v), 3)
    except (TypeError, ValueError):
        return None


def _series(res):
    """First list of items in a Radar 'top' result (top_0, attacks_target, ...), skipping meta."""
    return [v for k, v in res.items() if k != "meta" and isinstance(v, list)]


def collect(token):
    out, names, notes = {}, {}, []
    for key, (layer, label) in LAYERS.items():
        L = {"label": label, "ranges": {}}
        for rng in RANGES:
            res = _get(f"{layer}/top/attacks", {"dateRange": [rng, rng + "control"], "limit": 40, "limitPerLocation": 6, "format": "json"}, token)
            ss = _series(res)
            cur = ss[0] if ss else []
            prev = {(i.get("originCountryAlpha2"), i.get("targetCountryAlpha2")): _f(i.get("value")) for i in (ss[1] if len(ss) > 1 else [])}
            pairs = []
            for i in cur:
                o, t, v = i.get("originCountryAlpha2"), i.get("targetCountryAlpha2"), _f(i.get("value"))
                if not o or not t or v is None:
                    continue
                names[o], names[t] = i.get("originCountryName") or o, i.get("targetCountryName") or t
                p = prev.get((o, t))
                pairs.append([o, t, v, round(v - p, 3) if p is not None else None])
            tops = {}
            for side in ("origin", "target"):
                r2 = _get(f"{layer}/top/locations/{side}", {"dateRange": rng, "limit": 12, "format": "json"}, token)
                s2 = _series(r2)
                rows = []
                for i in (s2[0] if s2 else []):
                    c = i.get(f"{side}CountryAlpha2") or i.get("clientCountryAlpha2") or i.get("countryAlpha2")
                    v = _f(i.get("value"))
                    if c and v is not None:
                        names[c] = i.get(f"{side}CountryName") or i.get("clientCountryName") or names.get(c, c)
                        rows.append([c, v])
                tops[side] = rows
            L["ranges"][rng] = {"pairs": pairs, "origins": tops["origin"], "targets": tops["target"]}
        # attack level: latest full day against the 28-day median of daily volume
        try:
            ts = _get(f"{layer}/timeseries", {"dateRange": "28d", "aggInterval": "1d", "format": "json"}, token)
            ser = next((v for k, v in ts.items() if k != "meta" and isinstance(v, dict) and "timestamps" in v), None)
            vals = []
            if ser:
                key2 = next((k for k, v in ser.items() if k != "timestamps" and isinstance(v, list)), None)
                vals = [_f(x) for x in (ser.get(key2) or [])]
            vals = [v for v in vals if v is not None]
            if len(vals) >= 8:
                today, base = vals[-2] if len(vals) > 1 else vals[-1], statistics.median(vals[:-1])
                ratio = today / base if base else None
                lvl = None if ratio is None else 1 if ratio < 0.8 else 2 if ratio < 1.15 else 3 if ratio < 1.6 else 4 if ratio < 2.5 else 5
                L["level"] = {"value": lvl, "ratio": round(ratio, 2) if ratio else None, "series": vals[-28:],
                              "dates": [t[:10] for t in (ser.get("timestamps") or [])][-28:]}
        except Exception as e:  # level is optional
            notes.append(f"{label} level unavailable ({str(e)[:80]})")
        out[key] = L
    return out, names, notes


def build(stamp, prev):
    token = os.environ.get("CLOUDFLARE_RADAR_TOKEN", "").strip()
    base = {"generated": stamp, "source": "Cloudflare Radar", "license": "CC BY-NC 4.0", "source_url": "https://radar.cloudflare.com/security"}
    if not token:
        return dict(base, status="no_token", layers={}, names={}), "Attack map: no Cloudflare Radar token configured (CLOUDFLARE_RADAR_TOKEN)"
    try:
        layers, names, notes = collect(token)
        n = sum(len(L["ranges"]["1d"]["pairs"]) for L in layers.values())
        return dict(base, status="ok", layers=layers, names=names), f"Attack map: Cloudflare Radar ok, {n} routes in the last 24 h" + (("; " + "; ".join(notes)) if notes else "")
    except Exception as e:
        msg = str(e)[:200]
        if prev and prev.get("status") in ("ok", "stale"):
            return dict(prev, status="stale", stale_since=prev.get("stale_since") or stamp), f"Attack map: Cloudflare Radar failed ({msg}); showing previous data"
        return dict(base, status="error", error=msg, layers={}, names={}), f"Attack map: Cloudflare Radar failed ({msg})"
