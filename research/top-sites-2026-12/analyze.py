"""Aggregate pages.jsonl + endpoints.jsonl into the study's numbers (summary.json + sites.json).

Definitions (deliberately strict, so every claim errs on the side of under-stating):

* website: a Tranco domain whose home page returned 2xx HTML over HTTPS (after same-site
  redirects). Infrastructure hostnames (no home page), off-site redirects, bot walls and
  unreachable domains are excluded.
* origin: a host the home page HTML makes the browser connect to: everything it loads (scripts,
  styles, fonts, images, frames, media), every connection it asks for ahead of time (preconnect,
  preload) and where its forms submit. Hosts named only in a dns-prefetch hint are NOT origins: the
  hint opens no connection. This is pqcheckup.net.discover, the code behind pqcheckup.com/graph.
  JavaScript is not executed, so every origin count is a LOWER bound.
* post-quantum (pq): verdict ``pq_default``: a browser-like client offering X25519MLKEM768
  alongside classical groups actually negotiates a post-quantum hybrid.
* not post-quantum (not_pq): reachable, and the verdict is pq_supported_not_preferred,
  pq_obsolete_only, classical_only or no_tls13: a browser gets classical key exchange.
* unknown: unreachable, inconclusive, a scanner error, or INCONSISTENT: the pq / not_pq verdict
  differs from an independent earlier run (endpoints-retest.jsonl), or OpenSSL's re-check
  contradicted it (verify-disagreements.json, written by publish.py). Either way it is a mixed
  server fleet behind one name. Unknown is never counted as pq or as not_pq.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from pqcheckup.net.discover import registrable_domain

HERE = Path(__file__).resolve().parent
NOT_PQ = {"pq_supported_not_preferred", "pq_obsolete_only", "classical_only", "no_tls13"}
GRADES = ("A", "B", "C", "D", "F")


def state(ep: dict | None) -> str:
    if ep is None or not ep.get("reachable") or ep.get("inconsistent"):
        return "unknown"
    k = ep["kex_status"]
    if k == "pq_default":
        return "pq"
    if k in NOT_PQ:
        return "not_pq"
    return "unknown"


def pct(n: int, d: int) -> float:
    return round(100 * n / d, 1) if d else 0.0


def load_eps(name: str) -> dict[str, dict]:
    path = HERE / name
    if not path.exists():
        return {}
    rows = (json.loads(x) for x in path.read_text().splitlines() if x.strip())
    return {f"{e['host']}:{e['port']}": e for e in rows}


def main() -> None:
    pages = [json.loads(x) for x in (HERE / "pages.jsonl").read_text().splitlines() if x.strip()]
    pages.sort(key=lambda p: p["rank"])
    eps = load_eps("endpoints.jsonl")
    retest = load_eps("endpoints-retest.jsonl")
    compared = [
        k
        for k in eps
        if k in retest and state(eps[k]) != "unknown" and state(retest[k]) != "unknown"
    ]
    inconsistent = sorted(k for k in compared if state(eps[k]) != state(retest[k]))
    # Servers whose OpenSSL re-check (publish.py) contradicted the scan: also a mixed fleet.
    dis_path = HERE / "verify-disagreements.json"
    verify_changed = sorted(
        {f"{r['host']}:443" for r in json.loads(dis_path.read_text())} if dis_path.exists() else ()
    )
    for k in {*inconsistent, *verify_changed}:
        if k in eps:
            eps[k] = {**eps[k], "inconsistent": True}

    sites = []
    for p in pages:
        if p["outcome"] != "ok":
            continue
        prim = eps.get(f"{p['landing']}:443")
        pstate = state(prim)
        nodes = []
        for o in p["origins"]:
            ep = eps.get(f"{o['host']}:{o['port']}")
            nodes.append({**o, "state": state(ep), "grade": ep["grade"] if ep else "?"})
        tp = [n for n in nodes if n["third_party"]]
        fp = [n for n in nodes if not n["third_party"]]
        # Weakest link over nodes with a definite verdict only (unknown/inconsistent excluded).
        graded = ([prim["grade"]] if pstate != "unknown" else []) + [
            n["grade"] for n in nodes if n["state"] != "unknown"
        ]
        known_grades = [g for g in graded if g in GRADES]
        weakest = max(known_grades, key=GRADES.index) if known_grades else "?"
        if pstate == "unknown":
            cat = "unknown"
        elif pstate == "not_pq":
            cat = "front_door_classical"
        elif any(n["state"] == "not_pq" for n in tp):
            cat = "side_door"
        elif any(n["state"] == "not_pq" for n in fp):
            cat = "first_party_gap"
        else:
            cat = "all_pq"
        sites.append(
            {
                "rank": p["rank"],
                "domain": p["domain"],
                "landing": p["landing"],
                "primary_state": pstate,
                "primary_kex": prim["kex_status"] if prim else None,
                "primary_grade": prim["grade"] if prim and pstate != "unknown" else "?",
                "weakest": weakest,
                "n_origins": len(nodes),
                "n_tp": len(tp),
                "capped": p["origins_capped"],
                "tp_not_pq": sorted({n["host"] for n in tp if n["state"] == "not_pq"}),
                "fp_not_pq": sorted({n["host"] for n in fp if n["state"] == "not_pq"}),
                "category": cat,
            }
        )

    known = [s for s in sites if s["primary_state"] != "unknown"]
    K = len(known)
    pq_sites = [s for s in known if s["primary_state"] == "pq"]
    pq_with_tp = [s for s in pq_sites if s["n_tp"] > 0]
    side = [s for s in pq_with_tp if s["category"] == "side_door"]
    cats = Counter(s["category"] for s in known)
    prim_kex = Counter(s["primary_kex"] for s in known)
    primary_df = sum(1 for s in known if s["primary_grade"] in ("D", "F"))
    weakest_df = sum(1 for s in known if s["weakest"] in ("D", "F"))

    # Non-pq third-party origins by how many websites connect to them.
    tp_refs: dict[str, set[str]] = defaultdict(set)
    sole_blocker: Counter[str] = Counter()  # the ONLY non-pq node on an otherwise-pq site
    for s in known:
        for h in s["tp_not_pq"]:
            tp_refs[h].add(s["domain"])
        if s["category"] == "side_door" and len(s["tp_not_pq"]) == 1 and not s["fp_not_pq"]:
            sole_blocker[s["tp_not_pq"][0]] += 1
    by_provider: dict[str, set[str]] = defaultdict(set)
    for h, doms in tp_refs.items():
        by_provider[registrable_domain(h)] |= doms

    # Every third-party origin (any state) by reach, and how side doors are referenced.
    all_tp: dict[str, set[str]] = defaultdict(set)
    side_kinds: Counter[str] = Counter()
    side_hosts = {s["domain"]: set(s["tp_not_pq"]) for s in side}
    for p in pages:
        if p["outcome"] != "ok":
            continue
        for o in p["origins"]:
            if o["third_party"]:
                all_tp[f"{o['host']}:{o['port']}"].add(p["domain"])
            if o["host"] in side_hosts.get(p["domain"], ()):
                side_kinds.update(k for k in o["kinds"] if k != "dns-prefetch")
    # Side doors the page fetches something from as it loads, vs. ones named only in a preconnect
    # hint (the browser opens the connection; the HTML does not show what is then sent on it) or
    # as a form target (contacted when the visitor submits, not on load).
    not_on_load = {"preconnect", "dns-prefetch", "form"}
    page_kinds = {
        p["domain"]: {o["host"]: set(o["kinds"]) for o in p["origins"]}
        for p in pages
        if p["outcome"] == "ok"
    }
    side_direct = [
        s
        for s in side
        if any(page_kinds[s["domain"]].get(h, set()) - not_on_load for h in s["tp_not_pq"])
    ]
    tp_states = Counter(state(eps.get(k)) for k in all_tp)
    tp_known = tp_states["pq"] + tp_states["not_pq"]

    def ep_row(hostport: str) -> dict:
        e = eps.get(hostport, {})
        return {
            "kex": e.get("kex_status"),
            "group": e.get("group"),
            "grade": e.get("grade"),
            "platforms": e.get("platforms", []),
        }

    n_origins = [s["n_origins"] for s in sites]
    n_tp = [s["n_tp"] for s in sites]
    stamps = sorted(e["scanned_at"] for e in eps.values() if e.get("scanned_at"))
    summary = {
        "tranco_list": "648YX",
        "tranco_window": "2026-11-08..2026-12-07",
        "scanned_from": stamps[0] if stamps else None,
        "scanned_to": stamps[-1] if stamps else None,
        "domains": len(pages),
        "page_outcomes": dict(Counter(p["outcome"] for p in pages)),
        "endpoints_scanned": len(eps),
        "retest_compared": len(compared),
        "retest_identical": len(compared) - len(inconsistent),
        "retest_identical_pct": pct(len(compared) - len(inconsistent), len(compared)),
        "retest_inconsistent": inconsistent,
        "verify_changed": verify_changed,
        "inconsistent_total": len({*inconsistent, *verify_changed}),
        "websites": len(sites),
        "websites_primary_known": K,
        "primary_pq": len(pq_sites),
        "primary_pq_pct": pct(len(pq_sites), K),
        "primary_kex": dict(prim_kex.most_common()),
        "primary_classical_pct": pct(prim_kex["classical_only"], K),
        "primary_no_tls13_pct": pct(prim_kex["no_tls13"], K),
        "primary_grades": dict(Counter(s["primary_grade"] for s in known)),
        "weakest_grades": dict(Counter(s["weakest"] for s in known)),
        "primary_df": primary_df,
        "primary_df_pct": pct(primary_df, K),
        "weakest_df": weakest_df,
        "weakest_df_pct": pct(weakest_df, K),
        "origins_per_site_median": statistics.median(n_origins) if n_origins else 0,
        "tp_per_site_median": statistics.median(n_tp) if n_tp else 0,
        "sites_with_tp": sum(1 for x in n_tp if x),
        "sites_with_tp_pct": pct(sum(1 for x in n_tp if x), len(sites)),
        "sites_capped": sum(1 for s in sites if s["capped"]),
        "categories": dict(cats),
        "pq_sites_with_tp": len(pq_with_tp),
        "side_door": len(side),
        "side_door_pct": pct(len(side), len(pq_with_tp)),
        "side_door_ref_kinds": dict(side_kinds.most_common()),
        "side_door_direct": len(side_direct),
        "side_door_direct_pct": pct(len(side_direct), len(pq_with_tp)),
        "side_door_hint_or_form_only": len(side) - len(side_direct),
        "a_or_b_to_d_or_f": sum(
            1 for s in known if s["primary_grade"] in ("A", "B") and s["weakest"] in ("D", "F")
        ),
        "unique_tp_origins": len(all_tp),
        "unique_tp_states": dict(tp_states),
        "unique_tp_pq_pct": pct(tp_states["pq"], tp_known),
        "top_not_pq_tp_origins": [
            {"host": h, "sites": len(d), **ep_row(f"{h}:443")}
            for h, d in sorted(tp_refs.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:25]
        ],
        "top_not_pq_providers": [
            {"provider": prov, "sites": len(d)}
            for prov, d in sorted(by_provider.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]
        ],
        "sole_blockers": [{"host": h, "sites": n} for h, n in sole_blocker.most_common(15)],
        "most_common_tp_origins": [
            {"origin": k, "sites": len(d), **ep_row(k)}
            for k, d in sorted(all_tp.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:25]
        ],
    }
    (HERE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (HERE / "sites.json").write_text(json.dumps(sites, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if not isinstance(v, list)}, indent=1))


if __name__ == "__main__":
    main()
