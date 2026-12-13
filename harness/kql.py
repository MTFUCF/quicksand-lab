"""Run a KQL file against the lab workspace and print / export the results.

  python harness/kql.py kql/01_run_results.kql [--csv results/run_results.csv] [--cols a,b,c] [--part N]

Files with several queries separated by ";" + blank line: --part picks one (1-based); single-line `let` lines at the
top of the file are shared by every part.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / ".lab" / "config.json").read_text())


def query(text: str) -> list[dict]:
    # Call the Log Analytics query API directly: az.cmd on Windows mangles long or multi-line queries.
    az = shutil.which("az") or shutil.which("az.cmd")
    tok = subprocess.run([az, "account", "get-access-token", "--resource", "https://api.loganalytics.io",
                          "--query", "accessToken", "-o", "tsv"], capture_output=True, text=True).stdout.strip()
    r = requests.post(f"https://api.loganalytics.io/v1/workspaces/{CFG['workspaceCustomerId']}/query",
                      json={"query": text}, headers={"Authorization": f"Bearer {tok}"}, timeout=180)
    if r.status_code != 200:
        sys.exit(r.text[:3000])
    t = r.json()["tables"][0]
    names = [c["name"] for c in t["columns"]]
    return [dict(zip(names, row)) for row in t["rows"]]


def select_part(text: str, part: int | None) -> str:
    if not part:
        return text
    parts = [p for p in re.split(r";[ \t]*\r?\n[ \t]*\r?\n", text) if p.strip()]
    if part == 1:
        return parts[0]
    # leading `let` statements of the first part are shared by every part
    shared = []
    for stmt in re.split(r";[ \t]*\r?\n", parts[0]):
        code = "\n".join(l for l in stmt.splitlines() if not l.strip().startswith("//")).strip()
        if code.startswith("let "):
            shared.append(code + ";")
        elif code:
            break
    return "\n".join(shared) + "\n" + parts[part - 1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--csv")
    ap.add_argument("--cols")
    ap.add_argument("--part", type=int)
    ap.add_argument("--since", help="UTC start of one test round (e.g. 2026-12-13T22:40:00Z): every ago(...) lower "
                                    "bound in the query is replaced, so only that round's data is counted")
    a = ap.parse_args()
    text = select_part(Path(a.file).read_text(encoding="utf-8"), a.part)
    if a.since:
        text = re.sub(r"ago\([^)]*\)", f"datetime({a.since})", text)
    rows = query(text)
    if a.csv and rows:
        Path(a.csv).parent.mkdir(parents=True, exist_ok=True)
        with open(a.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    cols = a.cols.split(",") if a.cols else (list(rows[0].keys()) if rows else [])
    print(" | ".join(cols))
    for r in rows:
        print(" | ".join(str(r.get(c, "")) for c in cols))


if __name__ == "__main__":
    main()
