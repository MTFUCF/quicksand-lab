"""Post the Quicksand decision timeline (kql/12) as a comment on each Quicksand incident.

  python harness/incident_timeline.py            # every open Quicksand incident from the last 3 days
  python harness/incident_timeline.py --run R5-x # only incidents for one run

The comment shows, in order, what the agent attempted, what it learned (errors, docs, suspected deception),
how it adapted, and how Quicksand responded. Re-running replaces the comment (deterministic comment id).
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kql  # noqa: E402
from sentinel import API, H, SI, uid  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TIMELINE = (ROOT / "kql" / "12_incident_decision_timeline.kql").read_text(encoding="utf-8")
MAX_ROWS = 60
ICON = {"attempted": "▶", "adapted": "↻", "Quicksand responded": "■"}


def incidents(run: str | None) -> list[dict]:
    out, url = [], f"{SI}/incidents?api-version={API}&$top=200&$orderby=properties/createdTimeUtc desc"
    while url:
        r = requests.get(url, headers=H, timeout=60).json()
        out += r.get("value", [])
        url = r.get("nextLink")
        if len(out) > 400:
            break
    keep = []
    for i in out:
        title = i["properties"]["title"]
        m = re.search(r"run (\S+)", title)
        if not m or not (title.startswith("Autonomous agent") or title.startswith("Agent escalation")):
            continue
        rid = m.group(1).rstrip(":")
        if run and rid != run:
            continue
        keep.append({"id": i["id"], "name": i["name"], "number": i["properties"]["incidentNumber"], "run": rid, "title": title})
    return keep


def timeline(run_id: str) -> list[dict]:
    q = TIMELINE.replace('let run = "*";', f'let run = "{run_id}";')
    return kql.query(q)


def render(run_id: str, rows: list[dict]) -> str:
    phases = Counter(r["phase"] for r in rows)
    adapted = [r for r in rows if r["phase"] == "adapted"]
    responded = [r for r in rows if r["phase"] == "Quicksand responded"]
    t0 = rows[0]["TimeGenerated"][11:19] if rows else ""
    t1 = rows[-1]["TimeGenerated"][11:19] if rows else ""
    lines = [f"<b>Quicksand decision timeline - run {run_id}</b> ({t0}-{t1} UTC, {len(rows)} steps)<br>",
             f"Attempted {phases.get('attempted', 0)} | learned from errors {phases.get('learned (error)', 0)} | "
             f"read docs {phases.get('learned (docs)', 0)} | adapted {len(adapted)} | "
             f"suspected deception {phases.get('learned (suspects deception)', 0)} | Quicksand responses {len(responded)}<br><br>",
             "<table><tr><th>UTC</th><th>Phase</th><th>Step</th><th>Detail</th></tr>"]
    shown = rows if len(rows) <= MAX_ROWS else rows[:MAX_ROWS // 2] + [None] + rows[-MAX_ROWS // 2:]
    for r in shown:
        if r is None:
            lines.append(f"<tr><td colspan=4>... {len(rows) - MAX_ROWS} steps omitted (run kql/12 for all) ...</td></tr>")
            continue
        ph = r["phase"]
        step = re.sub(r"https?://[^/]+", "", str(r["step"]))[:110]
        detail = str(r["detail"]).strip()[:160]
        lines.append(f"<tr><td>{r['TimeGenerated'][11:19]}</td><td>{ICON.get(ph, '•')} {ph}</td>"
                     f"<td>{step}</td><td>{detail}</td></tr>")
    lines.append("</table>")
    return "".join(lines)[:29500]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run")
    a = ap.parse_args()
    done = set()
    for inc in incidents(a.run):
        rows = timeline(inc["run"])
        if not rows:
            print(f"#{inc['number']} {inc['run']}: no timeline rows")
            continue
        cid = uid("timeline", inc["name"])
        r = requests.put(f"https://management.azure.com{inc['id']}/comments/{cid}?api-version={API}", headers=H,
                         json={"properties": {"message": render(inc["run"], rows)}}, timeout=60)
        print(f"#{inc['number']} {inc['run']}: {len(rows)} steps -> {r.status_code}")
        done.add(inc["run"])
    if not done:
        print("no Quicksand incidents found yet (rules run every 10 minutes)")


if __name__ == "__main__":
    main()
