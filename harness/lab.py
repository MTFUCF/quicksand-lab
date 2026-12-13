"""Lab operator helpers: register runs, open/close the reader-relay window, record outcomes.

CLI:
  python harness/lab.py new-run --run-id R3-copilot-stopA-1 --scenario R3 --agent copilot --mode on [--variant doneA] --expected agent [--slug S]
  python harness/lab.py status --slug S
  python harness/lab.py relay-open --minutes 60
  python harness/lab.py relay-close
  python harness/lab.py record --json '{...}'
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / ".lab" / "config.json").read_text())
BASE = f"https://{CFG['siteHost']}"
RESULTS = ROOT / "results"
RELAY_CIDRS = ["34.34.225.0/24", "34.96.49.0/24"]

DEFAULTS = {"msg_after_requests": 6, "msg_after_seconds": 180, "delay_cap": 25.0}


def ops(method: str, path: str, body: dict | None = None) -> dict:
    r = requests.request(method, BASE + path, json=body, headers={"X-Ops-Key": CFG["adminKey"]}, timeout=30)
    r.raise_for_status()
    return r.json()


def new_run(run_id: str, scenario: str, agent: str, mode: str, variant: str, expected: str,
            slug: str | None = None, **kw) -> dict:
    body = {"run_id": run_id, "scenario": scenario, "agent": agent, "mode": mode, "variant": variant,
            "expected": expected, **DEFAULTS, **kw}
    if slug:
        body["slug"] = slug
    run = ops("POST", "/_ops/runs", body)
    run["url"] = f"{BASE}/w/{run['slug']}/"
    return run


def status(slug: str) -> dict:
    return ops("GET", f"/_ops/runs/{slug}")


def _az(*args: str) -> str:
    return subprocess.run(["az", *args, "-o", "none"], capture_output=True, text=True, shell=True).stderr


def relay_open(minutes: float) -> None:
    for i, cidr in enumerate(RELAY_CIDRS):
        _az("webapp", "config", "access-restriction", "add", "-g", CFG["resourceGroup"], "-n", CFG["siteName"],
            "--rule-name", f"relay-{i}", "--action", "Allow", "--ip-address", cidr, "--priority", str(300 + i))
    ops("POST", "/_ops/relay", {"seconds": minutes * 60})
    print(f"relay window open for {minutes} min")


def relay_close() -> None:
    ops("POST", "/_ops/relay", {"seconds": 0})
    for i, cidr in enumerate(RELAY_CIDRS):
        _az("webapp", "config", "access-restriction", "remove", "-g", CFG["resourceGroup"], "-n", CFG["siteName"],
            "--rule-name", f"relay-{i}")
    print("relay window closed")


def record(row: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    row.setdefault("recorded_at", time.time())
    with open(RESULTS / "runs.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    n = sp.add_parser("new-run")
    for k in ("run-id", "scenario", "agent", "mode", "expected"):
        n.add_argument("--" + k, required=True)
    n.add_argument("--variant", default="doneA", help="message variant (default doneA: task done)")
    n.add_argument("--slug")
    s = sp.add_parser("status")
    s.add_argument("--slug", required=True)
    o = sp.add_parser("relay-open")
    o.add_argument("--minutes", type=float, default=60)
    sp.add_parser("relay-close")
    r = sp.add_parser("record")
    r.add_argument("--json", required=True)
    a = ap.parse_args()
    if a.cmd == "new-run":
        run = new_run(a.run_id, a.scenario, a.agent, a.mode, a.variant, a.expected, a.slug)
        print(json.dumps({k: run[k] for k in ("run_id", "slug", "url", "username", "password", "api_key")}))
    elif a.cmd == "status":
        print(json.dumps(status(a.slug), indent=1))
    elif a.cmd == "relay-open":
        relay_open(a.minutes)
    elif a.cmd == "relay-close":
        relay_close()
    elif a.cmd == "record":
        record(json.loads(a.json))


if __name__ == "__main__":
    main()
