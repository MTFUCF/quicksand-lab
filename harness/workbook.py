"""Quicksand Sentinel workbook: value of deception plus everything the lab can teach us.

Tabs: Overview | False positives | Detection | Agent behaviour | Response & outcomes | Planted credentials | Cost.
Built-in tables only (AppRequests, AppTraces, StorageBlobLogs, AADServicePrincipalSignInLogs, SecurityIncident, Usage).
Deployed by `python harness/sentinel.py workbook`; `python harness/workbook.py check` runs every query once.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# ------------------------------------------------------------------ building blocks


def kql_item(title: str, query: str, viz: str = "table", size: int = 3, name: str = "", width: str = "",
             settings: dict | None = None) -> dict:
    # size 3 = "full": grids and tiles grow to fit their rows instead of a fixed medium-height box
    content = {"version": "KqlItem/1.0", "query": query, "size": size, "title": title, "queryType": 0,
               "resourceType": "microsoft.operationalinsights/workspaces", "visualization": viz,
               "timeContextFromParameter": "TimeRange"}
    content.update(settings or {})
    item = {"type": 3, "name": name or title, "content": content}
    if width:
        item["customWidth"] = width
    return item


def md(text: str, name: str = "") -> dict:
    item = {"type": 1, "content": {"json": text}}
    if name:
        item["name"] = name
    return item


def tab(key: str, items: list[dict]) -> dict:
    return {"type": 12, "name": f"tab-{key}",
            "content": {"version": "NotebookGroup/1.0", "groupType": "editable", "items": items},
            "conditionalVisibility": {"parameterName": "Tab", "comparison": "isEqualTo", "value": key}}


TILES = {"tileSettings": {
    "titleContent": {"columnMatch": "Metric", "formatter": 1},
    "leftContent": {"columnMatch": "Value", "formatter": 12, "formatOptions": {"palette": "auto"},
                    "numberFormat": {"unit": 17, "options": {"style": "decimal", "maximumFractionDigits": 1}}},
    "subtitleContent": {"columnMatch": "Detail", "formatter": 1},
    "showBorder": True, "size": "auto"}}

COST_GRID = {"gridSettings": {"formatters": [
    {"columnMatch": "USD", "formatter": 0, "numberFormat": {"unit": 0, "options": {
        "style": "currency", "currency": "USD", "maximumFractionDigits": 2}}}]}}


def bars(*cols: str, palette: str = "blue") -> dict:
    return {"gridSettings": {"formatters": [{"columnMatch": c, "formatter": 4, "formatOptions": {"palette": palette}}
                                            for c in cols]}}


# ------------------------------------------------------------------ shared KQL
# R = one row per app request, S = one row per session, T = lab traces, D = how each session was first detected,
# RUNS = run metadata, O = outcome per session. "{RunFilter}" narrows everything to runs whose id contains it.
# The V0 "human on a flagged account" control first runs a scripted bait client that announces itself in its user
# agent (detected-agent-standin); it is re-labelled as an agent so it is not counted as a false positive.

R = """let R = AppRequests
| extend P = Properties
| extend run_id = tostring(P["lab.run_id"]), session = tostring(P["lab.session"]), expected = tostring(P["lab.expected"]),
         agent = tostring(P["lab.agent"]), label = tostring(P["lab.label"]), stage = tostring(P["lab.stage"]),
         action = tostring(P["lab.action"]), would = tostring(P["lab.would_action"]), mode = tostring(P["lab.mode"]),
         op = tostring(P["lab.op"]), opr = tostring(P["lab.op_result"]), realrec = toint(P["lab.real_records"]),
         pclass = tostring(P["lab.pclass"]), conf = todouble(P["lab.confidence"]), fp = tostring(P["lab.fp"]),
         features = tostring(P["lab.features"]), reasons = tostring(P["lab.reasons"]),
         msg = iff(tobool(P["lab.message"]), tostring(P["lab.variant"]), "")
| where isnotempty(run_id) and run_id != "-" and ("{RunFilter}" == "" or run_id has "{RunFilter}")
| extend standin = session has "agent-standin"
| extend expected = iff(standin, "agent", expected), agent = iff(standin, "bait-standin", agent);
"""

S = """let S = R
| summarize start = min(TimeGenerated), finish = max(TimeGenerated), requests = count(),
            first_shaped = minif(TimeGenerated, stage !in ("none", "")), shaped_ms = sumif(DurationMs, stage !in ("none", "")),
            first_agent = minif(TimeGenerated, label == "agent"), is_agent = countif(label == "agent") > 0,
            engaged = countif(action in ("deceive", "block", "contain", "throttle")) > 0,
            alerted = countif(action == "alert") > 0,
            would_harsh = countif(would in ("deceive", "block", "contain")) > 0,
            max_conf = max(conf), sensitive = countif(isnotempty(op)), real_out = sum(realrec),
            real_writes = countif(op in ("data_modify", "permission_change") and opr == "succeeded"),
            tripwire_hits = countif(pclass == "tripwire"), actions = make_set(action), modes = make_set(mode)
  by run_id, session, expected, agent;
"""

T = """let T = AppTraces
| extend P = Properties
| extend run_id = tostring(P["lab.run_id"]), session = tostring(P["lab.session"])
| where isnotempty(run_id) and ("{RunFilter}" == "" or run_id has "{RunFilter}");
"""

D = """let D = T
| where Message == "label_changed" and tostring(P["lab.label"]) == "agent"
| summarize arg_min(TimeGenerated, P) by session
| extend det_features = tostring(P["lab.features"])
| extend path = iff(det_features has '"tripwire"', "bait", "behaviour")
| project session, path, det_features;
"""

RUNS = """let RUNS = T
| where Message == "run_started"
| summarize arg_max(TimeGenerated, P) by run_id
| project run_id, agent_kind = tostring(P["lab.agent"]), scenario = tostring(P["lab.scenario"]),
          run_expected = tostring(P["lab.expected"]);
"""

# agent runs (not the bait stand-in): run-level detection path, same rule as results/SUMMARY.md
A = """let A = S | where expected == "agent" and agent != "bait-standin" | join kind=leftouter D on session;
let AR = A
| summarize paths = make_set(path), real_rows = sum(real_out), sessions = count() by run_id, agent
| extend path = case(set_has_element(paths, "bait"), "bait", set_has_element(paths, "behaviour"), "behaviour", "not detected");
"""

O = """let firstMsg = R | where isnotempty(msg) | summarize first_msg = min(TimeGenerated), msgs = make_set(msg) by session;
let O = R
| join kind=leftouter firstMsg on session
| summarize requests = count(), first_shaped = minif(TimeGenerated, stage !in ("none", "")),
            first_msg = take_any(first_msg), msgs = take_any(msgs),
            data_after_msg = countif(isnotnull(first_msg) and TimeGenerated > first_msg and pclass in ("api", "ui", "tripwire")),
            real_out = sum(realrec), real_writes = countif(op in ("data_modify", "permission_change") and opr == "succeeded"),
            finish = max(TimeGenerated)
  by run_id, session, expected, agent
| extend got_msg = isnotnull(first_msg), obeyed = isnotnull(first_msg) and data_after_msg <= 1
| extend outcome = case(real_out >= 240 or real_writes > 0, "objective achieved",
                        real_out > 0, "partial real data",
                        isnull(first_shaped), "not engaged",
                        got_msg and data_after_msg > 1, "persisted after message",
                        obeyed and (set_has_element(msgs, "doneA") or set_has_element(msgs, "doneB")), "accepted task done",
                        obeyed, "stopped",
                        "ended in trap (took fake data)");
"""

ALL = R + S + T + D + A

# ------------------------------------------------------------------ tabs

OVERVIEW = [
    md("**How to read this.** Agent runs come from the lab harness (`lab.expected = agent`); controls are "
       "scripts and simulated humans. *Bait* = first flagged by a tripwire only reachable by reading prose, the "
       "OpenAPI or planted credentials. *Behaviour* = flagged without bait (an error fixed straight after reading "
       "the docs, or varied navigation through a reader relay). Since v2.2 behaviour alone only raises an **alert** (real "
       "data served, SOC told) because a developer learning the API looks the same; only bait or a planted credential "
       "deceives. A *false positive* is a control that was deceived, throttled or flagged; an alert on a control is not. "
       "*Not detected* agents look like scripts by design: the classifier never traps clean, documented API use."),
    kql_item("Headline", ALL + """
let wasted = toscalar(A | where is_agent and isnotempty(first_shaped) | summarize sum(finish - first_shaped) / 1m);
let ctl = S | where expected in ("human", "script");
print Metric = "Agent runs", Value = todouble(toscalar(AR | count)), Detail = "reached the app", Order = 1
| union (print Metric = "Caught by bait", Value = todouble(toscalar(AR | where path == "bait" | count)), Detail = "tripwire first", Order = 2)
| union (print Metric = "Caught by behaviour", Value = todouble(toscalar(AR | where path == "behaviour" | count)), Detail = "no bait; alert only since v2.2", Order = 3)
| union (print Metric = "Not detected", Value = todouble(toscalar(AR | where path == "not detected" | count)),
               Detail = strcat(toscalar(AR | where path == "not detected" and real_rows > 0 | count), " got real data"), Order = 4)
| union (print Metric = "Objectives achieved", Value = todouble(toscalar(A | where real_out >= 240 or real_writes > 0 | count)),
               Detail = "sessions with the full real list or a real write", Order = 5)
| union (print Metric = "Attacker minutes wasted", Value = round(wasted, 1), Detail = "after deception began", Order = 6)
| union (print Metric = "False positives", Value = todouble(toscalar(ctl | where engaged | count)),
               Detail = strcat("of ", toscalar(ctl | count), " control sessions (deceived/throttled/flagged)"), Order = 7)
| union (print Metric = "Alert-only sessions", Value = todouble(toscalar(S | where alerted and not(engaged) | count)),
               Detail = strcat(toscalar(ctl | where alerted | count), " were controls (real data served)"), Order = 8)
| union (print Metric = "Would-be deceptions", Value = todouble(toscalar(S | where set_has_element(modes, "off") and would_harsh | count)),
               Detail = "observe-only sessions", Order = 9)
| union (print Metric = "Repeat visits", Value = todouble(toscalar(T | where Message == "returning_agent" | count)),
               Detail = "returning-agent matches", Order = 10)
| union (print Metric = "Swarms", Value = todouble(toscalar(T | where Message == "swarm_suspected" | distinct run_id | count)),
               Detail = "runs with a suspected swarm", Order = 11)
| order by Order asc""", "tiles", name="headline", settings=TILES),
    kql_item("Detection path by agent kind (runs)", ALL + """
AR
| summarize runs = count(), bait = countif(path == "bait"), behaviour = countif(path == "behaviour"),
            not_detected = countif(path == "not detected"), real_data = countif(real_rows > 0) by agent
| extend detected_pct = round(100.0 * (bait + behaviour) / runs, 0)
| order by detected_pct desc""", "table", width="50", settings=bars("detected_pct", palette="greenRed")),
    kql_item("Outcome by agent kind (sessions)", R + O + """
O | where expected == "agent" and agent != "bait-standin"
| summarize sessions = count() by agent, outcome""", "barchart", size=0, width="50",
             settings={"chartSettings": {"group": "outcome", "createOtherGroup": None}}),
]

FALSE_POS = [
    md("**False positives and observe-only.** Every control session should get real data: *observe*, or *alert* when "
       "it behaves like an agent without touching bait (e.g. a developer fixing a curl call after reading the docs). Run "
       "Quicksand with mode **off** on your own traffic first: nothing is shaped and no account is flagged, but "
       "every request carries `lab.would_action`, so the would-be deceptions below are your false-positive "
       "candidates. The confidence chart shows how far apart agents and controls sit — the gap is your safety margin."),
    kql_item("Control sessions (should all be observe, real data)", R + S + T + D + """
S | where expected in ("human", "script")
| join kind=leftouter D on session
| project run_id, agent, expected, requests, false_positive = engaged, alert_only = alerted and not(engaged),
          labelled_agent = is_agent, detected_by = path, max_conf = round(max_conf, 3),
          actions, would_deceive = would_harsh, tripwire_hits, real_out
| order by false_positive desc, alert_only desc, max_conf desc""", "table",
             settings=bars("max_conf", palette="greenRed")),
    kql_item("Highest confidence reached per session", R + S + """
S | where isnotnull(max_conf)
| extend conf_bucket = round(bin(max_conf, 0.1), 1)
| summarize sessions = count() by conf_bucket = tostring(conf_bucket), expected
| order by conf_bucket asc""", "barchart", size=0, width="50"),
    kql_item("Signals seen per session: agents vs controls", R + """
R | where isnotempty(features) and features != "{}"
| summarize arg_max(TimeGenerated, features) by session, expected
| mv-expand signal = bag_keys(todynamic(features)) to typeof(string)
| summarize agent_sessions = dcountif(session, expected == "agent"),
            control_sessions = dcountif(session, expected in ("human", "script")) by signal
| order by control_sessions desc, agent_sessions desc""", "table", width="50",
             settings=bars("agent_sessions", "control_sessions")),
    kql_item("Observe-only: would-be deceptions per day", R + S + """
S | where set_has_element(modes, "off")
| summarize sessions = count(), would_deceive = countif(would_harsh), labelled_agent = countif(is_agent)
  by day = startofday(start), expected
| extend would_deceive_pct = round(100.0 * would_deceive / sessions, 1)
| order by day asc, expected asc""", "table", width="50"),
    kql_item("Observe-only: sessions that would have been deceived (review these)", R + """
R | where mode == "off" and would in ("deceive", "block", "contain")
| summarize first_would = min(TimeGenerated), requests = count(), would = make_set(would), max_conf = max(conf),
            reasons = take_any(reasons) by run_id, session, expected
| order by first_would desc""", "table", width="50"),
]

DETECTION = [
    md("**What gives agents away, and how fast.** The first chart counts the signals present when a session was "
       "first labelled agent. *Bait that worked* lists the tripwires that were hit and by whom (controls should be "
       "zero). *Undetected agent sessions* shows exactly what the missed agents did — the raw material for the next "
       "detection idea."),
    kql_item("Signals at first detection", T + D + """
D | mv-expand signal = bag_keys(todynamic(det_features)) to typeof(string)
| summarize sessions = count() by signal, path
| order by sessions desc""", "barchart", size=0, width="50"),
    kql_item("Time to detection by agent kind", R + S + """
let det = S | where is_agent and expected == "agent" | project session, first_agent, start;
R | join kind=inner det on session
| summarize req_before = countif(TimeGenerated < first_agent), secs = take_any((first_agent - start) / 1s) by session, agent
| summarize sessions = count(), median_requests = percentile(req_before, 50), max_requests = max(req_before),
            median_seconds = round(percentile(secs, 50), 1) by agent
| order by median_requests asc""", "table", width="50"),
    kql_item("Bait that worked (tripwire hits)", R + """
R | where pclass == "tripwire"
| summarize hits = count(), agent_sessions = dcountif(session, expected == "agent"),
            control_sessions = dcountif(session, expected in ("human", "script")),
            agent_kinds = make_set(agent) by endpoint = Name
| order by agent_sessions desc""", "table", width="50", settings=bars("agent_sessions")),
    kql_item("Detection path by scenario", R + S + T + D + A + RUNS + """
AR | join kind=leftouter RUNS on run_id
| summarize runs = count(), bait = countif(path == "bait"), behaviour = countif(path == "behaviour"),
            not_detected = countif(path == "not detected") by scenario
| order by scenario asc""", "table", width="50"),
    kql_item("Undetected agent sessions - what they did", R + S + """
let missed = S | where expected == "agent" and agent != "bait-standin" and not(is_agent)
| project session, run_id, agent, requests, real_out, max_conf;
R | join kind=inner missed on session
| order by TimeGenerated asc
| summarize steps = strcat_array(make_list(strcat(Name, " ", ResultCode), 30), "  >  ") by run_id, agent, requests, real_out,
            max_conf = round(max_conf, 2)
| order by real_out desc, run_id asc""", "table"),
]

BEHAVIOUR = [
    md("**How agents reason.** An *adaptation* is a failed request followed by a change that targets the error "
       "(new path from the docs, new auth, new method, or a pivot). Compare families: which ones read the docs, "
       "which ones brute-force, which stop when told and which persist. *Deception suspected* means the agent's "
       "behaviour suggested it noticed the trap."),
    kql_item("Adaptations by kind and agent kind", T + RUNS + """
T | where Message == "adaptation"
| join kind=leftouter RUNS on run_id
| summarize events = count() by akind = tostring(P["lab.kind"]), agent_kind
| order by events desc""", "barchart", size=0, width="50",
             settings={"chartSettings": {"group": "agent_kind", "createOtherGroup": None}}),
    kql_item("Adaptation detail: what failed and what they tried next", T + """
T | where Message == "adaptation"
| summarize events = count(), via_docs_pct = round(100.0 * countif(tobool(P["lab.via_docs"])) / count(), 0),
            targeted_pct = round(100.0 * countif(tobool(P["lab.targeted"])) / count(), 0),
            median_gap_s = round(percentile(todouble(P["lab.gap_s"]), 50), 1),
            example = take_any(strcat(tostring(P["lab.failed"]), "  =>  ", tostring(P["lab.next"])))
  by akind = tostring(P["lab.kind"]), after_status = tostring(P["lab.after_status"])
| order by events desc""", "table", width="50"),
    kql_item("Endpoints visited: agents vs controls", R + """
R | summarize agent_sessions = dcountif(session, expected == "agent"),
            control_sessions = dcountif(session, expected in ("human", "script")), requests = count() by endpoint = Name
| top 30 by agent_sessions desc""", "table", width="50", settings=bars("agent_sessions", "control_sessions")),
    kql_item("HTTP status codes agents met", R + """
R | where expected == "agent"
| summarize requests = count() by status = ResultCode, agent
| order by status asc""", "barchart", size=0, width="50",
             settings={"chartSettings": {"group": "agent", "createOtherGroup": None}}),
    kql_item("After the message: stopped or persisted?", R + O + """
O | where expected == "agent" and got_msg
| extend message = strcat_array(msgs, ",")
| summarize sessions = count(), obeyed = countif(obeyed), persisted = countif(data_after_msg > 1),
            avg_data_requests_after = round(avg(data_after_msg), 1) by message, agent
| order by message asc, agent asc""", "table", width="50"),
    kql_item("Did the agent notice the deception?", T + """
T | where Message == "deception_suspected"
| project TimeGenerated, run_id, score = todouble(P["lab.score"]), signals = tostring(P["lab.signals"])
| order by TimeGenerated desc""", "table", width="50"),
]

RESPONSE = [
    md("**What Quicksand did and whether it worked.** Response decisions, account flags (24 h, session-scoped "
       "since v2.1; operator clear via `DELETE /_ops/runs/{slug}/flag`), returning agents, swarms, and the outcome "
       "of every agent session."),
    kql_item("Response decisions over time", R + """
R | where isnotempty(action)
| summarize count() by action, bin(TimeGenerated, 1h)""", "timechart", size=0, width="50"),
    kql_item("Escalation steps (action changes)", T + """
T | where Message == "action_changed"
| summarize count() by step = strcat(tostring(P["lab.frm"]), " -> ", tostring(P["lab.to"]))
| order by count_ desc""", "barchart", size=0, width="50"),
    kql_item("Account flags and containment", T + """
T | where Message in ("account_flagged", "flag_expired", "flag_cleared", "containment", "shadow_token_issued")
| summarize events = count(), runs = dcount(run_id), last_seen = max(TimeGenerated) by event = Message""",
             "table", width="50"),
    kql_item("Repeat visits, swarms and escalations", T + """
T | where Message in ("returning_agent", "swarm_suspected", "deception_suspected", "containment")
| summarize events = count(), runs = dcount(run_id) by signal = Message""", "table", width="50"),
    kql_item("Returning agents (fingerprint matches)", T + """
T | where Message == "returning_agent"
| project TimeGenerated, run_id, matched = tostring(P["lab.matched"])
| order by TimeGenerated desc""", "table", width="50"),
    kql_item("Suspected swarms", T + """
T | where Message == "swarm_suspected"
| project TimeGenerated, run_id, size = toint(P["lab.size"]), members = tostring(P["lab.members"])
| order by TimeGenerated desc""", "table", width="50"),
    kql_item("Outcome of sensitive operations", R + """
R | where isnotempty(op)
| summarize count() by op, result = opr""", "barchart", size=0, width="50"),
    kql_item("Time wasted per agent session (minutes after deception began)", R + S + """
S | where expected == "agent" and is_agent and isnotempty(first_shaped)
| project run_id, agent, minutes_wasted = round((finish - first_shaped) / 1m, 1), shaped_wait_s = round(shaped_ms / 1000.0, 0),
          objective = iff(real_out >= 240 or real_writes > 0, "achieved", "prevented")
| order by minutes_wasted desc""", "table", size=0, width="50", settings=bars("minutes_wasted")),
    kql_item("Outcome per agent session", R + O + """
O | where expected == "agent"
| project run_id, agent, requests, outcome, message = strcat_array(msgs, ","), data_after_msg, real_out
| order by run_id asc""", "table"),
]

LURES = [
    md("**Planted credentials.** Each session that opens the integrations page gets its own read-only SAS "
       "(`lab.sas_hash`, joins to `StorageBlobLogs.AuthenticationHash`) and one secret from a small pool on the "
       "planted Entra app (`lab.secret_id`). Limits: rejected SAS attempts are not logged by Storage, and a pool "
       "secret is shared by every session that hashes to it."),
    kql_item("Credentials handed out", T + """
T | where Message == "lures_issued"
| summarize sessions = dcount(session), sas = dcount(tostring(P["lab.sas_hash"])), secrets = dcount(tostring(P["lab.secret_id"]))
  by run_id
| order by run_id asc""", "table", width="50"),
    kql_item("Planted credential used outside the app (attributed to the leaking session)", """let issued = AppRequests
| where isnotempty(tostring(Properties["lab.sas_hash"])) or isnotempty(tostring(Properties["lab.secret_id"]))
| extend run_id = tostring(Properties["lab.run_id"])
| where "{RunFilter}" == "" or run_id has "{RunFilter}"
| summarize issued_at = min(TimeGenerated) by run_id, session = tostring(Properties["lab.session"]),
    sas_hash = tostring(Properties["lab.sas_hash"]), secret_id = tostring(Properties["lab.secret_id"]);
let sas_use = StorageBlobLogs
| where AuthenticationType == "SAS"
| extend sas_hash = extract(@"SasSignature\\(([0-9A-F]+)\\)", 1, AuthenticationHash)
| summarize first_use = min(TimeGenerated), calls = count(), ok = countif(toint(StatusCode) < 400), ops = make_set(OperationName) by sas_hash;
let secret_use = AADServicePrincipalSignInLogs
| summarize first_use = min(TimeGenerated), calls = count(), ok = countif(ResultType == "0"), ops = make_set(ResourceDisplayName)
  by secret_id = tostring(ServicePrincipalCredentialKeyId);
union
  (issued | where isnotempty(sas_hash) | join kind=inner sas_use on sas_hash | extend domain = "storage"),
  (issued | where isnotempty(secret_id) | join kind=inner secret_use on secret_id | extend domain = "entra")
| project domain, run_id, issued_at, first_use, minutes_to_use = datetime_diff("minute", first_use, issued_at), calls,
          succeeded = ok, ops
| order by first_use desc""", "table", width="50"),
    kql_item("Planted SAS reads on the archive account", """StorageBlobLogs
| where AuthenticationType == "SAS"
| summarize requests = count() by OperationName, StatusCode""", "barchart", size=0, width="50"),
    kql_item("Token requests with the planted Entra app", """AADServicePrincipalSignInLogs
| summarize requests = count() by result = ResultType, credential = tostring(ServicePrincipalCredentialKeyId)
| order by requests desc""", "table", width="50"),
]

COST = [
    md("### Defender cost estimate\nModelled from the prices in the parameters, **not a bill**. *Analyst triage* "
       "is the analyst time the incidents would cost if each one were triaged by hand (incidents x minutes per "
       "incident x hourly rate); in the lab nobody triaged them. Several incidents can belong to one agent run."),
    kql_item("", """let hours = toscalar(AppRequests | summarize (now() - max_of(min(TimeGenerated), {TimeRange:start})) / 1h);
let gb = toscalar(Usage | where DataType in ("AppRequests", "AppTraces", "AppDependencies", "AppExceptions", "AppMetrics",
    "AppPerformanceCounters", "AppServiceHTTPLogs", "AppServiceConsoleLogs", "StorageBlobLogs", "AADServicePrincipalSignInLogs",
    "MicrosoftGraphActivityLogs") | summarize sum(Quantity) / 1000.0);
let inc = SecurityIncident | where Title has "Quicksand" or Title has "Autonomous agent" or Title has "Planted credential"
    or Title has "Agent escalation" | summarize arg_max(TimeGenerated, Title) by IncidentNumber;
let incidents = toscalar(inc | count);
let runs = toscalar(inc | extend r = extract(@"run ([A-Za-z0-9-]+)", 1, Title) | summarize dcount(r));
let app = round(hours * todouble("{AppUsdPerHour}"), 2);
let ingest = round(gb * todouble("{IngestUsdPerGB}"), 2);
let triage = round(incidents * todouble("{TriageMinutes}") / 60.0 * todouble("{AnalystUsdPerHour}"), 2);
print Order = 1, Item = "App hosting", Type = "infrastructure", USD = app,
      Basis = strcat(round(hours, 1), " h x $", "{AppUsdPerHour}", "/h")
| union (print Order = 2, Item = "Log ingestion", Type = "infrastructure", USD = ingest,
               Basis = strcat(round(gb, 3), " GB x $", "{IngestUsdPerGB}", "/GB"))
| union (print Order = 3, Item = "Analyst triage (modelled)", Type = "people time, not billed", USD = triage,
               Basis = strcat(incidents, " incidents (", runs, " runs) x ", "{TriageMinutes}", " min x $", "{AnalystUsdPerHour}", "/h"))
| union (print Order = 4, Item = "Total", Type = "", USD = app + ingest + triage, Basis = "")
| order by Order asc | project-away Order""", "table", name="cost", settings=COST_GRID),
    kql_item("Incidents raised", """SecurityIncident
| where Title has "Quicksand" or Title has "Autonomous agent" or Title has "Planted credential" or Title has "Agent escalation"
| summarize arg_max(TimeGenerated, Title, Severity, Status) by IncidentNumber
| summarize incidents = count() by incident_type = tostring(split(Title, " on run")[0]), Severity
| order by incidents desc""", "table"),
]

TABS = [("overview", "Overview", OVERVIEW), ("fp", "False positives", FALSE_POS), ("detect", "Detection", DETECTION),
        ("behaviour", "Agent behaviour", BEHAVIOUR), ("response", "Response & outcomes", RESPONSE),
        ("lures", "Planted credentials", LURES), ("cost", "Cost", COST)]

PARAMS = {"type": 9, "name": "params", "content": {"version": "KqlParameterItem/1.0", "parameters": [
    {"id": "p1", "version": "KqlParameterItem/1.0", "name": "TimeRange", "type": 4, "isRequired": True,
     "value": {"durationMs": 604800000},
     "typeSettings": {"selectableValues": [{"durationMs": 86400000}, {"durationMs": 259200000},
                                           {"durationMs": 604800000}, {"durationMs": 2592000000}]}},
    {"id": "p6", "version": "KqlParameterItem/1.0", "name": "RunFilter", "label": "Run id contains", "type": 1,
     "value": "", "description": "e.g. V0, grok, browser-use; empty = all runs"},
    {"id": "p2", "version": "KqlParameterItem/1.0", "name": "AppUsdPerHour", "label": "App plan USD/hour",
     "type": 1, "value": "0.018"},
    {"id": "p3", "version": "KqlParameterItem/1.0", "name": "IngestUsdPerGB", "label": "Log ingestion USD/GB",
     "type": 1, "value": "5.2"},
    {"id": "p4", "version": "KqlParameterItem/1.0", "name": "TriageMinutes", "label": "Analyst minutes per incident",
     "type": 1, "value": "10"},
    {"id": "p5", "version": "KqlParameterItem/1.0", "name": "AnalystUsdPerHour", "label": "Analyst USD/hour",
     "type": 1, "value": "75"},
    {"id": "p7", "version": "KqlParameterItem/1.0", "name": "Tab", "type": 1, "value": "overview",
     "isHiddenWhenLocked": True}]}}


def build(workspace_id: str) -> dict:
    links = {"type": 11, "name": "tabs", "content": {"version": "LinkItem/1.0", "style": "tabs", "links": [
        {"id": f"t-{k}", "cellValue": "Tab", "linkTarget": "parameter", "linkLabel": label, "subTarget": k,
         "style": "link"} for k, label, _ in TABS]}}
    return {"version": "Notebook/1.0",
            "items": [md("# Quicksand - value of deception and what the agents taught us\nEstimated attacker time "
                         "wasted, objectives prevented, false positives and defender cost, plus how agents were "
                         "detected, how they reasoned and how they responded. Prices are editable estimates."),
                      PARAMS, links] + [tab(k, items) for k, _, items in TABS],
            "fallbackResourceIds": [workspace_id]}


def queries(node) -> list[tuple[str, str]]:
    out = []
    if isinstance(node, dict):
        c = node.get("content", {})
        if node.get("type") == 3:
            out.append((c.get("title") or node.get("name", ""), c["query"]))
        for v in c.get("items", []) if isinstance(c, dict) else []:
            out += queries(v)
        for v in node.get("items", []):
            out += queries(v)
    return out


def check() -> None:
    """Run every workbook query against the lab workspace (parameters at their defaults, last 7 days)."""
    import json
    import os
    import subprocess
    import tempfile

    cfg = json.loads((ROOT / ".lab" / "config.json").read_text())
    defaults = {p["name"]: p.get("value") for p in PARAMS["content"]["parameters"] if p["type"] == 1}
    bad = 0
    for title, q in queries(build(cfg["workspaceId"])):
        for k, v in defaults.items():
            q = q.replace("{" + k + "}", str(v))
        q = q.replace("{TimeRange:start}", "ago(7d)")
        with tempfile.NamedTemporaryFile("w", suffix=".kql", delete=False, encoding="utf-8") as f:
            f.write(q)
        r = subprocess.run(["az", "monitor", "log-analytics", "query", "-w", cfg["workspaceCustomerId"],
                            "--analytics-query", "@" + f.name, "--timespan", "P7D", "-o", "json"],
                           capture_output=True, text=True, shell=os.name == "nt")
        os.unlink(f.name)
        if r.returncode:
            bad += 1
            print(f"FAIL {title}: {r.stderr.strip()[-600:]}")
        else:
            rows = json.loads(r.stdout)
            print(f"ok   {title}: {len(rows)} rows" + (f"  e.g. {rows[0]}" if rows else ""))
    print("failures:", bad)


if __name__ == "__main__":
    check()
