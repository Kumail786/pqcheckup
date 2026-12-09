"""Build the web page's data (pqcheckup/web/data/research-top-sites-2026-12.json) from the study.

Run after scan.py and analyze.py, from the repo root::

    .venv/bin/python research/top-sites-2026-12/publish.py

This is the gate between the raw data and anything published:

* every number comes from summary.json / sites.json (no hand-typed figures);
* every server the page NAMES is re-checked with OpenSSL (verify.py) and must agree with the scan;
  an example that disagrees, or is not in the data, is dropped and reported, never published;
* a random sample of website verdicts (fixed seed) is re-checked the same way.
"""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from pqcheckup.net.discover import registrable_domain

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify import OPENSSL, check  # noqa: E402

OUT = HERE.parent.parent / "pqcheckup" / "web" / "data" / "research-top-sites-2026-12.json"
NOT_PQ = {"pq_supported_not_preferred", "pq_obsolete_only", "classical_only", "no_tls13"}

# What each common third-party server is (public documentation of each service).
READY_NAMES = {
    "www.googletagmanager.com": "Google Tag Manager",
    "fonts.googleapis.com": "Google Fonts (stylesheets)",
    "fonts.gstatic.com": "Google Fonts (font files)",
    "cdn.cookielaw.org": "OneTrust cookie banner",
    "static.cloudflareinsights.com": "Cloudflare Web Analytics",
    "securepubads.g.doubleclick.net": "Google Ad Manager",
    "www.google.com": "Google",
    "assets.adobedtm.com": "Adobe tags (Launch)",
    "www.google-analytics.com": "Google Analytics",
    "ajax.googleapis.com": "Google Hosted Libraries",
    "cdn.jsdelivr.net": "jsDelivr",
    "cdnjs.cloudflare.com": "cdnjs",
    "www.gstatic.com": "Google static content",
    "geolocation.onetrust.com": "OneTrust",
    "use.typekit.net": "Adobe Fonts",
}
# Vendor behind each non-post-quantum provider domain (registrable domain of the server).
VENDORS = {
    "yandex.ru": "Yandex Metrica",
    "mail.ru": "Top@Mail.Ru counter (VK)",
    "alicdn.com": "Alibaba CDN",
    "mmstat.com": "Alibaba analytics",
    "clarity.ms": "Microsoft Clarity",
    "bing.com": "Microsoft Advertising (Bing)",
    "omtrdc.net": "Adobe Target",
    "demdex.net": "Adobe Audience Manager",
    "adnxs.com": "Xandr ad server (Microsoft)",
    "rubiconproject.com": "Magnite",
    "speedcurve.com": "SpeedCurve",
    "sentry-cdn.com": "Sentry",
    "chartbeat.net": "Chartbeat",
    "liadm.com": "LiveIntent",
    "mindbox.ru": "Mindbox",
    "cloud.gov": "U.S. GSA Touchpoints",
    "adsrvr.org": "The Trade Desk",
    "userway.org": "UserWay",
    "vidyard.com": "Vidyard",
    "126.net": "NetEase",
    "liveperson.net": "LivePerson",
    "trustarc.com": "TrustArc",
    "segment.io": "Segment (Twilio)",
    "pubmatic.com": "PubMatic",
}
# Side doors owned by the website's own company: site -> {provider domain: evidence}.
# "cert" evidence = the server's certificate names the company or also covers the site's domain.
OWN = {
    "microsoft.com": {
        "bing.com": "Microsoft’s own ad tag; certificate issued to Microsoft Corporation",
        "clarity.ms": "Microsoft’s own analytics; certificate issued to Microsoft Corporation",
    },
    "msn.com": {"bing.com": "Microsoft; certificate issued to Microsoft Corporation"},
    "salesforce.com": {"force.com": "Salesforce; certificate issued to Salesforce"},
    "alibaba.com": {"alicdn.com": "Alibaba’s CDN; certificate issued to Alibaba"},
    "intuit.com": {"intuitcdn.net": "Intuit’s CDN; certificate issued to Intuit Inc."},
    "vimeo.com": {"vimeocdn.com": "Vimeo’s CDN; its certificate also covers vimeo.com"},
    "weather.com": {"w-x.co": "its certificate also covers weather.com"},
    "merriam-webster.com": {"m-w.com": "its certificate also covers merriam-webster.com"},
    "primevideo.com": {"amazon.com": "Amazon, which runs Prime Video"},
    "bsky.app": {"bsky.social": "Bluesky’s own handle and server domain"},
    "elpais.com": {"prisa.com": "PRISA, El País’s publisher"},
    "lemonde.fr": {"lemde.fr": "Le Monde’s static-content domain"},
    "uol.com.br": {"jsuol.com": "UOL’s script domain"},
    "wp.pl": {"wpimg.pl": "WP’s image domain"},
    "ted.com": {"tedcdn.com": "TED’s CDN"},
    "free.fr": {"proxad.net": "Free’s network domain"},
    "wps.com": {"wpscdn.com": "WPS’s CDN"},
    "livejournal.com": {"livejournal.net": "LiveJournal’s static domain"},
    "aol.com": {"yahoo.com": "Yahoo, AOL’s parent company"},
}
OWN_SHOWN = 10  # the first entries above (strongest evidence) are the ones listed on the page
SIDE_EXAMPLES = [  # well-known websites, in this order, if they are side-door cases in the data
    "microsoft.com", "cnn.com", "ikea.com", "foxnews.com", "primevideo.com", "vimeo.com",
    "intuit.com", "latimes.com", "deloitte.com", "ted.com", "lemonde.fr", "nikkei.com",
    "salesforce.com", "cisco.com", "hp.com", "bsky.app", "cbsnews.com",
]  # fmt: skip
# Not fetched as the page loads: hints (the HTML does not show what is sent) and form targets.
NOT_ON_LOAD = {"preconnect", "dns-prefetch", "form"}
NO_TLS13_EXAMPLES = ["nbcnews.com", "mit.edu", "opera.com", "huawei.com", "genius.com"]
PLATFORMS = (
    "Cloudflare", "Akamai", "Fastly", "Amazon CloudFront", "Google Cloud Load Balancing",
    "Azure Front Door",
)  # fmt: skip


def jl(name: str) -> list[dict]:
    return [json.loads(x) for x in (HERE / name).read_text().splitlines() if x.strip()]


def openssl_says(r: dict, want: str) -> bool:
    """Does OpenSSL's verdict support the scan's ``want`` (pq | classical | no_tls13)?"""
    v = r["openssl_verdict"]
    if want == "pq":
        return v == "pq"
    if want == "no_tls13":
        return v == "no_tls13"
    return v in ("classical", "no_tls13")  # classical claim: a browser gets no hybrid


def main() -> None:
    summary = json.loads((HERE / "summary.json").read_text())
    sites = json.loads((HERE / "sites.json").read_text())
    eps = {f"{e['host']}:{e['port']}": e for e in jl("endpoints.jsonl")}
    inconsistent = set(summary["retest_inconsistent"]) | set(summary["verify_changed"])
    by_domain = {s["domain"]: s for s in sites}
    browser = json.loads((HERE / "browser-checks.json").read_text())["sites"]
    page_kinds = {
        p["domain"]: {o["host"]: set(o["kinds"]) for o in p["origins"]}
        for p in jl("pages.jsonl")
        if p["outcome"] == "ok"
    }

    def nameable(site: str, hosts: list[str]) -> list[str]:
        """Hosts the page may NAME for ``site``: fetched as its HTML loads (script, image, style,
        font, preload, ...), or seen receiving requests in a real browser (browser-checks.json).
        A server referenced only by a preconnect hint or a form target is never named alone."""
        confirmed = set(browser.get(site, {}).get("confirmed", []))
        return [h for h in hosts if page_kinds[site].get(h, set()) - NOT_ON_LOAD or h in confirmed]

    def scan_state(host: str) -> str | None:
        e = eps.get(f"{host}:443")
        if e is None or not e["reachable"] or f"{host}:443" in inconsistent:
            return None
        if e["kex_status"] == "pq_default":
            return "pq"
        if e["kex_status"] == "no_tls13":
            return "no_tls13"
        return "classical" if e["kex_status"] in NOT_PQ else None

    # ---- candidate content, from the data ------------------------------------------------
    ready = [
        {"host": r["origin"].rsplit(":", 1)[0], "sites": r["sites"]}
        for r in summary["most_common_tp_origins"][:10]
    ]
    holdouts = []
    for r in summary["top_not_pq_tp_origins"]:
        vendor = VENDORS.get(registrable_domain(r["host"]))
        if vendor and r["sites"] >= 2:
            holdouts.append({"host": r["host"], "vendor": vendor, "sites": r["sites"]})
    side = [
        {
            "site": d,
            "landing": by_domain[d]["landing"],
            "grade": by_domain[d]["primary_grade"],
            "weakest": by_domain[d]["weakest"],
            "hosts": nameable(d, by_domain[d]["tp_not_pq"])[:3],
        }
        for d in SIDE_EXAMPLES
        if d in by_domain
        and by_domain[d]["category"] == "side_door"
        and nameable(d, by_domain[d]["tp_not_pq"])
    ][:8]
    own_cases = []
    for d, owned in OWN.items():
        s = by_domain.get(d)
        if not s or s["category"] != "side_door":
            continue
        hits = [h for h in s["tp_not_pq"] if registrable_domain(h) in owned]
        if hits:
            shown = nameable(d, hits)
            own_cases.append(
                {
                    "site": d,
                    "host": shown[0] if shown else None,
                    "note": owned[registrable_domain(shown[0])] if shown else None,
                }
            )
    no_tls13 = [
        d
        for d in NO_TLS13_EXAMPLES
        if d in by_domain
        and by_domain[d]["primary_state"] == "not_pq"
        and by_domain[d]["primary_kex"] == "no_tls13"
    ]

    # ---- verify every named server with OpenSSL ---------------------------------------
    claims: dict[str, str] = {}  # host -> what the page will say about it
    for t in ready:
        claims[t["host"]] = scan_state(t["host"]) or "?"
    for t in holdouts:
        claims[t["host"]] = scan_state(t["host"]) or "?"
    for s in side:
        claims[s["landing"]] = "pq"
        for h in s["hosts"]:
            claims[h] = scan_state(h) or "?"
    for o in own_cases:
        if o["host"]:
            claims[o["host"]] = scan_state(o["host"]) or "?"
    for d in no_tls13:
        claims[by_domain[d]["landing"]] = "no_tls13"
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(zip(claims, pool.map(check, claims), strict=True))
    bad = {h for h, want in claims.items() if want == "?" or not openssl_says(results[h], want)}
    for h in sorted(bad):
        print(f"DROPPED {h}: scan={claims[h]} openssl={results[h]['openssl_verdict']}")
    # A reachable server that contradicts the scan is a mixed fleet: record it for analyze.py.
    changed = [
        {**results[h], "claim": claims[h]}
        for h in sorted(bad)
        if claims[h] != "?" and results[h]["openssl_verdict"] != "unreachable"
    ]
    (HERE / "verify.json").write_text(
        json.dumps([{**results[h], "claim": claims[h]} for h in sorted(claims)], indent=1) + "\n"
    )

    ready = [{**t, "vendor": READY_NAMES.get(t["host"], t["host"]), "state": claims[t["host"]]}
             for t in ready if t["host"] not in bad]  # fmt: skip
    holdouts = [{**t, "state": claims[t["host"]]} for t in holdouts if t["host"] not in bad]
    side = [
        {**s, "hosts": [h for h in s["hosts"] if h not in bad]}
        for s in side
        if s["landing"] not in bad and set(s["hosts"]) - bad
    ]
    own_shown_sites = list(OWN)[:OWN_SHOWN]
    own_examples = [
        o for o in own_cases if o["host"] and o["host"] not in bad and o["site"] in own_shown_sites
    ]
    no_tls13 = [d for d in no_tls13 if by_domain[d]["landing"] not in bad]
    assert all(t["state"] == "pq" for t in ready), "the page says the most common are all pq"

    # ---- random sample of website verdicts --------------------------------------------
    rng = random.Random(648)
    sample = []
    for kex in ("pq_default", "classical_only", "no_tls13"):
        pool_ = [s for s in sites if s["primary_kex"] == kex and s["primary_state"] != "unknown"]
        sample += rng.sample(pool_, min(15, len(pool_)))
    want = {"pq_default": "pq", "classical_only": "classical", "no_tls13": "no_tls13"}
    with ThreadPoolExecutor(max_workers=8) as pool:
        sample_res = list(pool.map(check, [s["landing"] for s in sample]))
    sample_rows = [
        {**r, "claim": want[s["primary_kex"]], "agree": openssl_says(r, want[s["primary_kex"]])}
        for s, r in zip(sample, sample_res, strict=True)
    ]
    reached = [r for r in sample_rows if r["openssl_verdict"] != "unreachable"]
    sample_disagree = [r["host"] for r in reached if not r["agree"]]
    (HERE / "verify-sites-sample.json").write_text(json.dumps(sample_rows, indent=1) + "\n")
    if sample_disagree:
        print(f"SAMPLE DISAGREES: {sample_disagree}")
    changed += [r for r in reached if not r["agree"]]
    if changed:
        dis_path = HERE / "verify-disagreements.json"
        known_dis = json.loads(dis_path.read_text()) if dis_path.exists() else []
        seen = {r["host"] for r in known_dis}
        known_dis += [r for r in changed if r["host"] not in seen]
        dis_path.write_text(json.dumps(known_dis, indent=1) + "\n")
        print(f"recorded {len(changed)} changed server(s): re-run analyze.py, then publish.py")

    # ---- platform readiness (data-backed CDN statement) --------------------------------
    plat: dict[str, Counter[str]] = {p: Counter() for p in PLATFORMS}
    for k, e in eps.items():
        if (
            not e["reachable"]
            or k in inconsistent
            or e["kex_status"] not in NOT_PQ | {"pq_default"}
        ):
            continue
        for p in PLATFORMS:
            if p in e["platforms"]:
                plat[p]["pq" if e["kex_status"] == "pq_default" else "not"] += 1
    platforms = []
    for p, c in plat.items():
        total = c["pq"] + c["not"]
        if total:
            platforms.append({"name": p, "servers": total, "pq_pct": round(100 * c["pq"] / total)})
    platforms_ready = [p for p in platforms if p["servers"] >= 20 and p["pq_pct"] >= 95]

    # ---- the page's data ----------------------------------------------------------------
    s = summary
    known = s["websites_primary_known"]
    first = datetime.fromisoformat(s["scanned_from"].replace("Z", "+00:00"))
    last = datetime.fromisoformat(s["scanned_to"].replace("Z", "+00:00"))
    days = f"{first.day}" if first.date() == last.date() else f"{first.day}–{last.day}"
    ver = subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout
    side_ab = sum(
        1 for x in sites if x["category"] == "side_door" and x["primary_grade"] in ("A", "B")
    )
    data = {
        "scanned_date": f"{days} {last:%B %Y} (UTC)",
        "scanned_month": f"{last:%B %Y}",
        "tranco_list": s["tranco_list"],
        "tranco_end": "7 December 2026",
        "openssl_version": re.search(r"OpenSSL (\S+)", ver).group(1),
        "verified_named": len(claims) - len(bad),
        "verified_sample": len(reached) - len(sample_disagree),
        "n": {
            "domains": s["domains"],
            "websites": s["websites"],
            "known": known,
            "unknown_primary": s["websites"] - known,
            "primary_pq": s["primary_pq"],
            "primary_pq_pct": s["primary_pq_pct"],
            "classical": s["primary_kex"].get("classical_only", 0)
            + s["primary_kex"].get("pq_supported_not_preferred", 0)
            + s["primary_kex"].get("pq_obsolete_only", 0),
            "classical_pct": round(
                100
                * (
                    s["primary_kex"].get("classical_only", 0)
                    + s["primary_kex"].get("pq_supported_not_preferred", 0)
                    + s["primary_kex"].get("pq_obsolete_only", 0)
                )
                / known,
                1,
            ),
            "no_tls13": s["primary_kex"].get("no_tls13", 0),
            "no_tls13_pct": s["primary_no_tls13_pct"],
            "sites_with_tp": s["sites_with_tp"],
            "sites_with_tp_pct": s["sites_with_tp_pct"],
            "pq_with_tp": s["pq_sites_with_tp"],
            "side_door": s["side_door"],
            "side_door_pct": s["side_door_pct"],
            "side_door_one_in": round(s["pq_sites_with_tp"] / s["side_door"]),
            "side_door_ab": side_ab,
            "side_door_direct": s["side_door_direct"],
            "side_door_direct_pct": s["side_door_direct_pct"],
            "side_door_direct_one_in": round(s["pq_sites_with_tp"] / s["side_door_direct"]),
            "side_door_hint_or_form_only": s["side_door_hint_or_form_only"],
            "primary_df_pct": s["primary_df_pct"],
            "weakest_df_pct": s["weakest_df_pct"],
            "a_or_b_to_d_or_f": s["a_or_b_to_d_or_f"],
            "unique_tp": s["unique_tp_origins"],
            "unique_tp_pq_pct": s["unique_tp_pq_pct"],
            "endpoints": s["endpoints_scanned"],
            "retest_compared": s["retest_compared"],
            "retest_identical_pct": s["retest_identical_pct"],
            "inconsistent": s["inconsistent_total"],
            "excluded_no_https": s["page_outcomes"].get("no_https", 0),
            "excluded_offsite": s["page_outcomes"].get("offsite_redirect", 0),
            "excluded_http_error": s["page_outcomes"].get("http_error", 0),
        },
        "ready": ready,
        "holdouts": holdouts[:12],
        "side_examples": side,
        "own_count": len(own_cases),
        "own_examples": own_examples,
        "no_tls13_examples": no_tls13,
        "platforms": platforms,
        "platforms_ready": platforms_ready,
    }
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in data.items() if k != "n"}, indent=1, ensure_ascii=False))
    print(json.dumps(data["n"], indent=1))
    print(f"\nnamed servers verified: {len(claims) - len(bad)}/{len(claims)}; "
          f"sample: {len(reached) - len(sample_disagree)}/{len(reached)} agree "
          f"({len(sample_rows) - len(reached)} unreachable by OpenSSL)")  # fmt: skip
    if changed:
        sys.exit(1)


if __name__ == "__main__":
    main()
