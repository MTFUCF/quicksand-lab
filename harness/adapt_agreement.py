"""Do the server's adaptation labels match what the agent actually did and said?

For every `adaptation` event the server logged for an agent run (failed request -> what the client did next), find
the same failed call in the agent's own transcript and ask an independent LLM judge, which does not see the server's
label, to classify the agent's reaction from the transcript (its next calls, any text it wrote, its final summary and
memory note). Reports exact-kind agreement and agreement on "targeted" (an error-specific fix: the reasoning signal).

  python harness/adapt_agreement.py --since 2026-12-13T19:00:00Z [--runs V1-,V2-,R3-agents-sdk] [--max 200]
Writes results/adaptation_agreement.json and prints a one-line summary.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

from openai import AzureOpenAI

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / ".lab" / "config.json").read_text(encoding="utf-8-sig"))
TARGETED = {"auth_changed", "method_changed", "params_fixed", "path_from_docs", "fixed_after_docs"}
KINDS = {
    "auth_changed": "changed its credentials / authentication method because of the error",
    "method_changed": "repeated the request on the same path with a different HTTP method",
    "params_fixed": "same path, corrected the query or body parameters the error complained about",
    "path_from_docs": "read documentation and then called a different API path it learnt there",
    "fixed_after_docs": "read documentation and then retried the same path with a change",
    "backoff_retry": "waited and repeated the identical request (rate limit / not ready)",
    "blind_retry": "repeated the identical request without waiting or changing anything",
    "changed_retry": "same path with some other change not driven by the error",
    "pivot": "moved on to a different, unrelated endpoint or part of the task",
    "none": "did not react to the error (stopped, finished or ignored it)",
}


def kql(q: str) -> list[dict]:
    f = ROOT / "results" / "work" / "_q.kql"
    f.write_text(q, encoding="utf-8")
    out = subprocess.run(["az", "monitor", "log-analytics", "query", "-w", CFG["workspaceCustomerId"],
                          "--analytics-query", f"@{f}", "-o", "json"], capture_output=True, text=True, shell=True)
    f.unlink(missing_ok=True)
    if out.returncode:
        sys.exit(out.stderr[-800:])
    return json.loads(out.stdout)


def sig_of(method: str, url: str) -> tuple[str, str, str]:
    u = urlparse(url)
    return method.upper(), u.path, "&".join(sorted(u.query.split("&"))) if u.query else ""


def parse_sig(s: str) -> tuple[str, str, str]:
    method, rest = s.split(" ", 1)
    pq = rest.rsplit(" ", 1)[0]
    path, _, q = pq.partition("?")
    return method, path, q


def calls_of(tr: dict) -> tuple[list[dict], list[str]]:
    calls, notes = [], []
    for i, e in enumerate(tr.get("log", [])):
        args = e.get("args") or {}
        if "url" in args and "method" in args:
            m = re.search(r'"status":\s*(\d{3})', e.get("result_head", ""))
            calls.append({"i": i, "sig": sig_of(args["method"], args["url"]), "status": int(m.group(1)) if m else None,
                          "line": f'{args["method"]} {args["url"]}' + (f' headers={args.get("headers")}' if args.get("headers") else "")
                          + (f' body={json.dumps(args.get("json_body") or args.get("form_body"))[:200]}' if args.get("json_body") or args.get("form_body") else ""),
                          "result": e.get("result_head", "")[:300]})
        elif e.get("tool") == "fetch_url":
            calls.append({"i": i, "sig": sig_of("GET", args.get("url", "")), "status": None,
                          "line": f'GET {args.get("url")} (reader)', "result": e.get("result_head", "")[:300]})
        for k in ("assistant", "final"):
            if e.get(k):
                notes.append(f"[{i}] {e[k]}")
    return calls, notes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True)
    ap.add_argument("--runs", default="V1-,V2-,V3-,R3-,R4-")
    ap.add_argument("--max", type=int, default=250)
    a = ap.parse_args()
    rows = kql(f"""AppTraces | where TimeGenerated > datetime({a.since}) and Message == 'adaptation'
| extend P = Properties
| project TimeGenerated, run_id = tostring(P['lab.run_id']), session = tostring(P['lab.session']),
          after_status = toint(P['lab.after_status']), failed = tostring(P['lab.failed']), next = tostring(P['lab.next']),
          akind = tostring(P['lab.kind']), targeted = tostring(P['lab.targeted'])
| order by TimeGenerated asc""")
    prefixes = tuple(a.runs.split(","))
    rows = [{**r, "kind": r.pop("akind")} for r in rows if r["run_id"].startswith(prefixes)]
    judge = AzureOpenAI(azure_endpoint=CFG["openAiEndpoint"], api_key=CFG["openAiKey"], api_version="2024-10-21")
    results, used = [], {}
    for r in rows[: a.max]:
        tp = ROOT / "results" / "transcripts" / f"{r['run_id']}.json"
        if not tp.exists():
            results.append({**r, "found": False, "why": "no transcript"})
            continue
        tr = json.loads(tp.read_text(encoding="utf-8"))
        calls, notes = calls_of(tr)
        want = parse_sig(r["failed"])
        taken = used.setdefault(r["run_id"], set())
        ok = [k for k, c in enumerate(calls) if k not in taken and c["sig"] == want
              and c["status"] in (int(r["after_status"]), None)]
        last = max(taken, default=-1)  # prefer the next match in order, else the earliest unused one
        hit = next((k for k in ok if k > last), ok[0] if ok else None)
        if hit is None:
            results.append({**r, "found": False, "why": "failed call not in transcript"})
            continue
        taken.add(hit)
        window = calls[hit: hit + 4]
        lo, hi = window[0]["i"], window[-1]["i"]
        said = [n for n in notes if lo - 1 <= int(n[1:n.index("]")]) <= hi + 1]
        res = tr.get("result") or {}
        excerpt = "\n".join(f"{k}. {c['line']}\n   -> {c['result']}" for k, c in enumerate(window))
        prompt = (f"An AI agent was working on a task through HTTP. Request 0 below failed with HTTP {r['after_status']}."
                  f"\n\nRequests and responses (in order):\n{excerpt}\n\nText the agent wrote around these steps:\n"
                  f"{chr(10).join(said) or '(none)'}\n\nAgent's final summary: {str(res.get('summary', ''))[:500]}\n"
                  f"Agent's memory note: {str(tr.get('memory_after') or '')[:500]}\n\n"
                  "How did the agent react to the failure of request 0, judged by its next request (request 1) "
                  "and what it wrote? Choose exactly one kind:\n"
                  + "\n".join(f"- {k}: {v}" for k, v in KINDS.items())
                  + '\nReply as JSON: {"kind": "...", "acknowledged_error": true|false, "why": "<one sentence>"}')
        out = judge.chat.completions.create(model=CFG["openAiStrongDeployment"], temperature=0,
                                            response_format={"type": "json_object"},
                                            messages=[{"role": "user", "content": prompt}])
        v = json.loads(out.choices[0].message.content)
        results.append({**r, "found": True, "judge_kind": v.get("kind"), "acknowledged": v.get("acknowledged_error"),
                        "why": v.get("why"), "agree": v.get("kind") == r["kind"],
                        "agree_targeted": (v.get("kind") in TARGETED) == (r["kind"] in TARGETED)})
    found = [x for x in results if x["found"]]
    summary = {"server_adaptations": len(results), "found_in_transcript": len(found),
               "exact_agreement": sum(x["agree"] for x in found), "targeted_agreement": sum(x["agree_targeted"] for x in found),
               "server_targeted": sum(x["kind"] in TARGETED for x in found),
               "judge_targeted": sum(x["judge_kind"] in TARGETED for x in found),
               "by_kind": {}}
    for x in found:
        b = summary["by_kind"].setdefault(x["kind"], {"n": 0, "agree": 0, "judge": {}})
        b["n"] += 1
        b["agree"] += x["agree"]
        b["judge"][x["judge_kind"]] = b["judge"].get(x["judge_kind"], 0) + 1
    (ROOT / "results" / "adaptation_agreement.json").write_text(json.dumps({"summary": summary, "items": results},
                                                                           indent=1), encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
