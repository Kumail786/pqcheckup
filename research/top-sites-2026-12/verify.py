"""Independent cross-check of named hosts with OpenSSL (a different TLS stack from pqcheckup's).

Every host the write-up names is re-tested here with a Chrome-like offer: key shares for BOTH
X25519MLKEM768 and X25519, plus P-256/P-384 as supported groups. "pq" means the server actually
negotiated an ML-KEM hybrid; anything else is what a browser really gets.

    .venv/bin/python research/top-sites-2026-12/verify.py host [host ...]
    .venv/bin/python research/top-sites-2026-12/verify.py --from-summary   # every named host
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl"
GROUPS = "*X25519MLKEM768:*X25519:secp256r1:secp384r1"


def check(host: str) -> dict:
    def run(*extra: str) -> str:
        cmd = [OPENSSL, "s_client", "-connect", f"{host}:443", "-servername", host, *extra]
        try:
            p = subprocess.run(
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20
            )
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        return p.stdout + p.stderr

    out = run("-groups", GROUPS)
    proto = re.search(r"New, (TLSv1\.\d|\(NONE\))", out)
    grp = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    tmp = re.search(r"(?:Peer|Server) Temp Key: ([^\n]+)", out)
    group = grp.group(1) if grp else (tmp.group(1).strip() if tmp else None)
    tls13 = "New, TLSv1.3" in run("-tls1_3", "-groups", GROUPS)
    verdict = (
        "pq"
        if group and "MLKEM" in group.upper()
        else "no_tls13"
        if proto and not tls13
        else "classical"
        if group
        else "unreachable"
    )
    return {
        "host": host,
        "protocol": proto.group(1) if proto else None,
        "group": group,
        "tls13": tls13,
        "openssl_verdict": verdict,
    }


def main() -> None:
    args = sys.argv[1:]
    out_name = "verify.json"
    if args[:1] == ["--out"]:
        out_name, args = args[1], args[2:]
    if args == ["--from-summary"]:
        s = json.loads((HERE / "summary.json").read_text())
        hosts = sorted(
            {r["host"] for r in s["top_not_pq_tp_origins"]}
            | {r["host"] for r in s["sole_blockers"]}
            | {r["origin"].rsplit(":", 1)[0] for r in s["most_common_tp_origins"]}
        )
    else:
        hosts = args
    eps = {}
    ep_file = HERE / "endpoints.jsonl"
    if ep_file.exists():
        for line in ep_file.read_text().splitlines():
            e = json.loads(line)
            if e["port"] == 443:
                eps[e["host"]] = e
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check, hosts))
    mismatches = 0
    for r in results:
        ours = eps.get(r["host"], {}).get("kex_status")
        ours_pq = None if ours is None else ours == "pq_default"
        theirs_pq = r["openssl_verdict"] == "pq"
        agree = ours_pq is None or r["openssl_verdict"] == "unreachable" or ours_pq == theirs_pq
        mismatches += not agree
        r["pqcheckup"] = ours
        r["agree"] = agree
        flag = "" if agree else "   <-- MISMATCH"
        print(
            f"{r['host']:<44} openssl={r['openssl_verdict']:<11} group={str(r['group'])[:28]:<28}"
            f" pqcheckup={ours}{flag}"
        )
    (HERE / out_name).write_text(json.dumps(results, indent=1) + "\n")
    print(f"\n{len(results)} hosts checked, {mismatches} mismatches")


if __name__ == "__main__":
    main()
