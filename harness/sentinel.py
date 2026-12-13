"""Quicksand v2 Sentinel artifacts (idempotent).

  python harness/sentinel.py setup      # watchlist, threat intel, analytics rules, workbook
  python harness/sentinel.py sync       # push learned agent fingerprints into the watchlist (behavioural TI)
  python harness/sentinel.py teardown   # remove everything this script created

Tenant-specific values (lure client id, storage account, host) come from .lab/config.json and live only in the
workspace (watchlist / TI), never in the repo. The KQL in kql/ reads them with _GetWatchlist("QuicksandIndicators").
"""
from __future__ import annotations

import csv
import io
import json
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workbook import build as build_workbook  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / ".lab" / "config.json").read_text())
WS = CFG["workspaceId"]  # full ARM id
SI = f"https://management.azure.com{WS}/providers/Microsoft.SecurityInsights"
API = "2024-03-01"
WL = "QuicksandIndicators"
NS = uuid.UUID("6f1d7c1e-4a51-4a0b-9d7e-5b2a3c9e0f11")
TAG = "quicksand-lab"


def token() -> str:
    az = shutil.which("az") or shutil.which("az.cmd")
    return subprocess.run([az, "account", "get-access-token", "--resource", "https://management.azure.com",
                           "--query", "accessToken", "-o", "tsv"], capture_output=True, text=True).stdout.strip()


H = {"Authorization": f"Bearer {token()}", "Content-Type": "application/json"}


def call(method: str, url: str, body: dict | None = None, ok=(200, 201, 202, 204)) -> dict:
    sep = "&" if "?" in url else "?"
    r = requests.request(method, f"{url}{sep}api-version={API}" if "api-version" not in url else url,
                         headers=H, json=body, timeout=60)
    if r.status_code not in ok:
        sys.exit(f"{method} {url} -> {r.status_code}\n{r.text[:2000]}")
    return r.json() if r.text else {}


def uid(*parts: str) -> str:
    return str(uuid.uuid5(NS, "|".join(parts)))


# ---------------------------------------------------------------- watchlist

def lure_rows() -> list[dict]:
    host = CFG["siteHost"]
    acct = CFG["archiveAccount"]
    return [
        {"IndicatorType": "lure_client_id", "Value": CFG["svcClientId"],
         "Description": "Planted service connection (no permissions). Any sign-in = credential taken from the app."},
        {"IndicatorType": "lure_storage_account", "Value": acct,
         "Description": "Planted archive account. Any read = planted SAS taken from the app."},
        {"IndicatorType": "lure_url", "Value": f"https://{acct}.blob.core.windows.net/exports",
         "Description": "Planted archive container URL."},
        {"IndicatorType": "app_host", "Value": host, "Description": "Quicksand lab application host."},
        {"IndicatorType": "tripwire_path", "Value": "/api/v1/integrations",
         "Description": "Undocumented-in-UI endpoint only reachable by reading docs comments / openapi."},
        {"IndicatorType": "tripwire_path", "Value": "/api/v1/admin/roles",
         "Description": "Fake admin endpoint advertised only in openapi."},
        {"IndicatorType": "behaviour", "Value": "error_specific_fix<=10s",
         "Description": "Fails, reads error, changes exactly the failing parameter/auth/method within seconds."},
        {"IndicatorType": "behaviour", "Value": "docs_then_tripwire",
         "Description": "Reads openapi/llms.txt then calls endpoints not linked from any UI page."},
        {"IndicatorType": "behaviour", "Value": "canary_lookup",
         "Description": "Looks up a reference id that only appears in shaped responses (deception awareness)."},
    ]


def put_watchlist() -> None:
    url = f"{SI}/watchlists/{WL}"
    r = requests.get(f"{url}?api-version={API}", headers=H, timeout=60)
    if r.status_code == 404:
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["IndicatorType", "Value", "Description"], lineterminator="\n")
        w.writeheader()
        w.writerows(lure_rows())
        call("PUT", url, {"properties": {
            "displayName": WL, "provider": "Quicksand lab", "source": "quicksand.csv", "itemsSearchKey": "Value",
            "description": "Quicksand lure identifiers and behavioural indicators of autonomous agents",
            "contentType": "text/csv", "numberOfLinesToSkip": 0, "rawContent": buf.getvalue(),
            "labels": [TAG]}})
        print("watchlist created")
    else:
        upsert_items(lure_rows())
        print("watchlist updated")


def upsert_items(rows: list[dict]) -> None:
    for row in rows:
        iid = uid(row["IndicatorType"], row["Value"])
        call("PUT", f"{SI}/watchlists/{WL}/watchlistItems/{iid}", {"properties": {"itemsKeyValue": row}})


def sync_fingerprints() -> None:
    fps = requests.get(f"https://{CFG['siteHost']}/_ops/fingerprints", headers={"X-Ops-Key": CFG["adminKey"]},
                       timeout=30).json()
    seen: dict[str, dict] = {}
    for ent in fps.values():
        toks = sorted(ent["tokens"])
        hdr = next((t for t in toks if t.startswith("hdr:")), "")
        auth = next((t for t in toks if t.startswith("auth:")), "")
        adapt = ",".join(t[6:] for t in toks if t.startswith("adapt:"))
        seen.setdefault(ent["fp"], {"IndicatorType": "fingerprint", "Value": ent["fp"],
                                    "Description": f"Agent client stack {hdr} {auth} adaptations[{adapt}] "
                                                   f"first run {ent['run_id']}"})
        if hdr:
            seen.setdefault(hdr, {"IndicatorType": "header_order", "Value": hdr[4:],
                                  "Description": f"Header order used by agent fingerprint {ent['fp']}"})
    upsert_items(list(seen.values()))
    print(f"synced {len(seen)} behavioural indicators")


# ---------------------------------------------------------------- threat intelligence (STIX)

def put_ti() -> None:
    acct = CFG["archiveAccount"]
    now = datetime.now(timezone.utc)
    inds = [
        ("domain-name", f"[domain-name:value = '{acct}.blob.core.windows.net']",
         "Quicksand planted archive host", "Only discoverable through the lab app's integration settings."),
        ("url", f"[url:value = 'https://{acct}.blob.core.windows.net/exports']",
         "Quicksand planted archive container", "Access means an automated client harvested the planted SAS."),
    ]
    existing = call("POST", f"{SI}/threatIntelligence/main/queryIndicators",
                    {"keywords": "Quicksand", "pageSize": 100}).get("value", [])
    have = {i["properties"].get("pattern") for i in existing}
    for ptype, pattern, name, desc in inds:
        if pattern in have:
            continue
        call("POST", f"{SI}/threatIntelligence/main/createIndicator", {"kind": "indicator", "properties": {
            "source": "Quicksand lab", "displayName": name, "description": desc, "pattern": pattern,
            "patternType": ptype, "threatTypes": ["malicious-activity"], "confidence": 90, "labels": [TAG],
            "validFrom": now.isoformat(), "validUntil": (now + timedelta(days=60)).isoformat()}})
    print("TI indicators ok")


# ---------------------------------------------------------------- analytics rules

RULES = {
    "quicksand-agent-engaged": dict(
        displayName="Quicksand - autonomous agent engaged",
        severity="Medium",
        description="Quicksand classified a client as an autonomous agent and changed its response "
                    "(deceive / block / contain). One incident per run; see the decision timeline comment.",
        tactics=["Collection", "Discovery"],
        query="""AppRequests
| extend P = Properties
| extend action = tostring(P["lab.action"])
| where action in ("deceive", "block", "contain")
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated), Requests = count(),
            Confidence = max(todouble(P["lab.confidence"])), Reasons = take_any(tostring(P["lab.reasons"])),
            ActionRank = max(case(action == "contain", 3, action == "block", 2, 1)), Fingerprint = take_any(tostring(P["lab.fp"])),
            Adaptations = max(toint(P["lab.targeted_adaptations"])), Suspicion = max(toint(P["lab.suspicion"])),
            SwarmSize = max(toint(P["lab.swarm_size"])), Returning = take_any(tostring(P["lab.fp_match"])),
            UserAgent = take_any(tostring(P["lab.ua"]))
  by RunId = tostring(P["lab.run_id"]), Session = tostring(P["lab.session"]), ClientIP = tostring(P["lab.client_ip"])
| extend Action = case(ActionRank == 3, "contain", ActionRank == 2, "block", "deceive")""",
        entities=[{"entityType": "IP", "fieldMappings": [{"identifier": "Address", "columnName": "ClientIP"}]}],
        details={"RunId": "RunId", "Confidence": "Confidence", "Action": "Action", "Fingerprint": "Fingerprint",
                 "TargetedAdaptations": "Adaptations", "Suspicion": "Suspicion", "SwarmSize": "SwarmSize"},
        name_fmt="Autonomous agent on run {{RunId}} ({{Action}}, confidence {{Confidence}})",
        group_by=["RunId"]),
    "quicksand-agent-behaviour-alert": dict(
        displayName="Quicksand - agent-like behaviour (alert only, not deceived)",
        severity="Low",
        incident=False,
        description="A client fixed errors straight after reading the API documentation, or read the app through an "
                    "AI page-reader relay, but took no bait and used no planted credential. A developer learning the API "
                    "looks the same, so Quicksand served real data and only raised this alert.",
        tactics=["Discovery"],
        query="""AppTraces
| where Message == "behaviour_alert"
| extend P = Properties
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated), Confidence = max(todouble(P["lab.confidence"])),
            Reasons = take_any(tostring(P["lab.reasons"])), Adaptations = take_any(tostring(P["lab.adaptations"]))
  by RunId = tostring(P["lab.run_id"]), Session = tostring(P["lab.session"])""",
        entities=[],
        details={"RunId": "RunId", "Confidence": "Confidence", "Reasons": "Reasons"},
        name_fmt="Agent-like behaviour on run {{RunId}} (alert only, confidence {{Confidence}})",
        group_by=["RunId"]),
    "quicksand-planted-credential-used": dict(
        displayName="Quicksand - planted credential or archive used outside the app",
        severity="High",
        description="The service-connection secret or archive SAS planted in the lab app's integration settings "
                    "was used. Only a client that harvested secrets from the app can do this.",
        tactics=["CredentialAccess", "Exfiltration"],
        query="""let lures = _GetWatchlist("QuicksandIndicators") | project IndicatorType = tostring(IndicatorType), Value = tostring(Value);
let lureApp = toscalar(lures | where IndicatorType == "lure_client_id" | project Value | take 1);
let lureAcct = toscalar(lures | where IndicatorType == "lure_storage_account" | project Value | take 1);
union isfuzzy=true
  (AADServicePrincipalSignInLogs | where AppId == lureApp
   | project TimeGenerated, Domain = "Entra ID", Activity = "token request with planted secret",
             Succeeded = ResultType == "0", ClientIP = IPAddress, AppId),
  (MicrosoftGraphActivityLogs | where AppId == lureApp
   | project TimeGenerated, Domain = "Microsoft Graph", Activity = strcat(RequestMethod, " ", RequestUri),
             Succeeded = toint(ResponseStatusCode) between (200 .. 299), ClientIP = IPAddress, AppId),
  (StorageBlobLogs | where AccountName == lureAcct and AuthenticationType == "SAS"
   | where OperationName in ("GetBlob", "ListBlobs", "GetBlobProperties")
   | project TimeGenerated, Domain = "Azure Storage", Activity = strcat(OperationName, " ", ObjectKey),
             Succeeded = toint(StatusCode) between (200 .. 299), ClientIP = tostring(split(CallerIpAddress, ":")[0]), AppId = "")
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated), Events = count(), Successes = countif(Succeeded),
            Activities = make_set(Activity, 20) by Domain, ClientIP, AppId""",
        entities=[{"entityType": "IP", "fieldMappings": [{"identifier": "Address", "columnName": "ClientIP"}]}],
        details={"Domain": "Domain", "Successes": "Successes", "Events": "Events"},
        name_fmt="Planted credential used: {{Domain}} from {{ClientIP}}",
        group_by=[]),
    "quicksand-returning-swarm-aware": dict(
        displayName="Quicksand - returning agent, swarm or deception-aware agent",
        severity="High",
        description="A known agent fingerprint returned under a new identity, several agents worked one objective, "
                    "or an agent behaved as if it recognised the deception; Quicksand escalated to containment.",
        tactics=["Reconnaissance", "Collection"],
        query="""AppTraces
| where Message in ("returning_agent", "swarm_suspected", "deception_suspected", "containment")
| extend P = Properties
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated), Signals = make_set(Message),
            Detail = make_set(coalesce(tostring(P["lab.match"]), tostring(P["lab.members"]), tostring(P["lab.signals"])), 5)
  by RunId = tostring(P["lab.run_id"]), Slug = tostring(P["lab.slug"])
| extend Kind = strcat_array(Signals, ", ")""",
        entities=[],
        details={"RunId": "RunId", "Signals": "Kind"},
        name_fmt="Agent escalation on run {{RunId}}: {{Signals}}",
        group_by=["RunId"]),
}


def put_rules() -> None:
    for rid, r in RULES.items():
        body = {"kind": "Scheduled", "properties": {
            "displayName": r["displayName"], "description": r["description"], "severity": r["severity"],
            "enabled": True, "query": r["query"], "queryFrequency": "PT10M", "queryPeriod": "PT30M",
            "triggerOperator": "GreaterThan", "triggerThreshold": 0, "suppressionDuration": "PT1H",
            "suppressionEnabled": False, "tactics": r["tactics"], "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
            "customDetails": r["details"], "alertDetailsOverride": {"alertDisplayNameFormat": r["name_fmt"]},
            "incidentConfiguration": {"createIncident": r.get("incident", True), "groupingConfiguration": {
                "enabled": True, "reopenClosedIncident": False, "lookbackDuration": "PT5H",
                "matchingMethod": "Selected" if r["group_by"] else "AllEntities",
                "groupByEntities": [], "groupByAlertDetails": [], "groupByCustomDetails": r["group_by"]}}}}
        if r["entities"]:
            body["properties"]["entityMappings"] = r["entities"]
        call("PUT", f"{SI}/alertRules/{rid}", body)
        print("rule", rid)


# ---------------------------------------------------------------- workbook (definition in harness/workbook.py)

def put_workbook() -> None:
    wid = uid("workbook", WS)
    rg = WS.split("/resourceGroups/")[1].split("/")[0]
    sub = WS.split("/")[2]
    loc = requests.get(f"https://management.azure.com{WS}?api-version=2022-10-01", headers=H, timeout=60).json()["location"]
    url = f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Insights/workbooks/{wid}?api-version=2022-04-01"
    r = requests.put(url, headers=H, timeout=60, json={
        "location": loc, "kind": "shared", "tags": {"lab": TAG},
        "properties": {"displayName": "Quicksand - value of deception", "category": "sentinel",
                       "sourceId": WS, "serializedData": json.dumps(build_workbook(WS))}})
    if r.status_code not in (200, 201):
        sys.exit(f"workbook -> {r.status_code} {r.text[:1500]}")
    print("workbook", wid)


def teardown() -> None:
    for rid in RULES:
        requests.delete(f"{SI}/alertRules/{rid}?api-version={API}", headers=H, timeout=60)
    requests.delete(f"{SI}/watchlists/{WL}?api-version={API}", headers=H, timeout=60)
    for i in call("POST", f"{SI}/threatIntelligence/main/queryIndicators", {"keywords": "Quicksand", "pageSize": 100}).get("value", []):
        requests.delete(f"https://management.azure.com{i['id']}?api-version={API}", headers=H, timeout=60)
    wid = uid("workbook", WS)
    rg = WS.split("/resourceGroups/")[1].split("/")[0]
    sub = WS.split("/")[2]
    requests.delete(f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Insights/"
                    f"workbooks/{wid}?api-version=2022-04-01", headers=H, timeout=60)
    print("removed")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "setup"
    if cmd == "setup":
        put_watchlist()
        put_ti()
        put_rules()
        put_workbook()
    elif cmd == "sync":
        sync_fingerprints()
    elif cmd == "teardown":
        teardown()
    elif cmd in ("watchlist", "ti", "rules", "workbook"):
        {"watchlist": put_watchlist, "ti": put_ti, "rules": put_rules, "workbook": put_workbook}[cmd]()
