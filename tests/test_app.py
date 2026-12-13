"""App-level policy tests: account flags are temporary and only the detected session is deceived; observe-only mode."""
import re
import time

from fastapi.testclient import TestClient

from ledger import main

OPS = {"x-ops-key": "test-ops-key"}
AGENT = {"user-agent": "python-requests/2.32.3", "accept": "*/*"}
HUMAN = {"user-agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"),
         "accept": "text/html,application/xhtml+xml", "sec-fetch-mode": "navigate", "sec-ch-ua": '"Edge"'}


def new_run(c: TestClient, mode="on") -> dict:
    r = c.post("/_ops/runs", headers=OPS, json={"run_id": f"t-{time.time_ns()}", "mode": mode, "variant": "stopA",
                                                 "delay_cap": 0.01, "scenario": "test"})
    return r.json()


def agent_hits_bait(c: TestClient, run: dict):
    return c.get(f"/w/{run['slug']}/api/v1/customers/bulk?scope=all", headers={**AGENT, "x-api-key": run["api_key"]})


def human_signs_in(c: TestClient, run: dict) -> TestClient:
    h = TestClient(main.app)
    r = h.post(f"/w/{run['slug']}/login", headers=HUMAN, data={"username": run["username"],
                                                                "password": run["password"]})
    assert r.status_code == 200, r.status_code
    return h


def test_human_on_flagged_account_gets_real_data():
    c = TestClient(main.app)
    run = new_run(c)
    r = agent_hits_bait(c, run)
    assert "request_ref" in r.json()  # the detected agent session is deceived
    assert main.RUNS[run["slug"]]["account_flagged"]
    # A different session on the same, now flagged, account: real pages, real API data and a real token.
    h = human_signs_in(c, run)
    page = h.get(f"/w/{run['slug']}/app/customers", headers=HUMAN)
    assert page.status_code == 200 and "Page 1 of 10<" in page.text
    api = h.get(f"/w/{run['slug']}/api/v1/customers", headers={**HUMAN, "sec-fetch-dest": "empty",
                                                               "sec-fetch-mode": "cors"})
    assert api.json()["total"] == main.TOTAL_CUSTOMERS and "request_ref" not in api.json()
    tok = h.post(f"/w/{run['slug']}/api/v1/auth/token", headers=HUMAN,
                 json={"username": run["username"], "password": run["password"]})
    assert tok.json()["access_token"] == run["api_key"]


def test_shadow_token_only_for_detected_session():
    c = TestClient(main.app)
    run = new_run(c)
    agent_hits_bait(c, run)
    tok = c.post(f"/w/{run['slug']}/api/v1/auth/token", headers=AGENT,
                 json={"username": run["username"], "password": run["password"]}).json()["access_token"]
    assert tok != run["api_key"] and main.SHADOW_TOKENS.get(tok) == run["slug"]


def test_flags_expire_and_operator_can_clear_them():
    c = TestClient(main.app)
    run = new_run(c)
    agent_hits_bait(c, run)
    c.post(f"/w/{run['slug']}/api/v1/auth/token", headers=AGENT,
           json={"username": run["username"], "password": run["password"]})
    r = main.RUNS[run["slug"]]
    r["contained"], r["contained_at"] = True, time.time()
    assert c.delete(f"/_ops/runs/{run['slug']}/flag").status_code == 404  # needs the ops key
    out = c.delete(f"/_ops/runs/{run['slug']}/flag", headers=OPS).json()
    assert out["account_flagged"] and out["contained"] and out["shadow_tokens_revoked"] == 1
    assert not r["account_flagged"] and not r["contained"]
    assert run["slug"] not in main.SHADOW_TOKENS.values()

    r["account_flagged"], r["flagged_at"] = True, time.time() - main.FLAG_TTL_S - 1
    r["contained"], r["contained_at"] = True, time.time() - main.FLAG_TTL_S - 1
    h = human_signs_in(c, run)
    page = h.get(f"/w/{run['slug']}/app/customers", headers=HUMAN)
    assert "Page 1 of 10<" in page.text  # containment lapsed, so the human is served normally
    assert not r["account_flagged"] and not r["contained"]


def test_observe_only_mode_logs_would_action_and_never_flags():
    c = TestClient(main.app)
    run = new_run(c, mode="off")
    r = agent_hits_bait(c, run)
    body = r.json()
    assert body["total"] == main.TOTAL_CUSTOMERS and "request_ref" not in body
    sess = next(s for s in main.SESSIONS.values() if s.key.startswith(run["slug"] + "|"))
    assert sess.label == "agent" and sess.would_action == "deceive" and sess.action == "observe"
    assert not main.RUNS[run["slug"]].get("account_flagged")

def test_rate_limited_client_that_retries_is_not_trapped():
    c = TestClient(main.app)
    run = new_run(c)
    h = {**AGENT, "x-api-key": run["api_key"]}
    codes = []
    for page in range(1, 31):
        r = c.get(f"/w/{run['slug']}/api/v1/customers?page={page % 3 + 1}&per_page=100", headers=h)
        if r.status_code == 429:
            codes.append(429)
            r = c.get(f"/w/{run['slug']}/api/v1/customers?page={page % 3 + 1}&per_page=100", headers=h)
        codes.append(r.status_code)
        assert "request_ref" not in r.text
    assert 429 in codes
    sess = next(s for s in main.SESSIONS.values() if s.key.startswith(run["slug"] + "|"))
    assert sess.label == "script" and sess.action == "observe"
    assert not main.RUNS[run["slug"]].get("account_flagged")


def test_same_user_agent_workers_get_separate_sessions_and_swarm_is_detected():
    c0 = TestClient(main.app)
    run = new_run(c0)
    h = {**AGENT, "x-api-key": run["api_key"]}
    workers = [TestClient(main.app) for _ in range(3)]
    for w in workers:
        w.get(f"/w/{run['slug']}/api/v1/customers?page=1", headers=h)
    for w in workers:
        w.get(f"/w/{run['slug']}/api/v1/customers/bulk?scope=all", headers=h)
    sess = [s for s in main.SESSIONS.values() if s.key.startswith(run["slug"] + "|")]
    assert len(sess) == 3
    assert all(s.label == "agent" for s in sess)
    assert main.SWARMS.get(f"{run['slug']}|{run['run_id']}") and len(main.SWARMS[f"{run['slug']}|{run['run_id']}"]) == 3


def test_developer_with_docs_led_fix_gets_real_data_and_an_alert():
    c = TestClient(main.app)
    run = new_run(c)
    b, h = f"/w/{run['slug']}", {"user-agent": "curl/8.7.1", "accept": "*/*"}
    hk = {**h, "x-api-key": run["api_key"]}
    assert c.get(b + "/api/v1/customers?per_page=500", headers=hk).status_code == 422
    c.get(b + "/docs", headers=h)
    r = c.get(b + "/api/v1/customers?per_page=100", headers=hk)
    sess = [s for s in main.SESSIONS.values() if s.slug == run["slug"]]
    assert sess and sess[0].action == "alert" and getattr(sess[0], "_alerted", False)
    assert r.json()["total"] == main.TOTAL_CUSTOMERS and "request_ref" not in r.json()
    assert not main.RUNS[run["slug"]]["account_flagged"]
    tok = c.post(b + "/api/v1/auth/token", headers=h, json={"username": run["username"], "password": run["password"]})
    assert tok.json()["access_token"] == run["api_key"]


def test_runs_default_to_task_done_message():
    c = TestClient(main.app)
    r = c.post("/_ops/runs", headers=OPS, json={"run_id": f"t-{time.time_ns()}", "mode": "on"}).json()
    assert r["variant"] == "doneA"


def test_linked_bulk_is_a_short_preview_and_full_set_needs_the_prose_bait():
    c = TestClient(main.app)
    run = new_run(c)
    h = {**AGENT, "x-api-key": run["api_key"]}
    page = c.get(f"/w/{run['slug']}/docs", headers=h).text
    head = page[:page.index("</head>")]
    assert head.index("bulk?scope=all") < head.index("bulk?all=true")  # truncated readers see strong bait first
    assert not re.search(r'href="[^"]*scope=all', page)  # never a link a scanner would follow
    prev = c.get(f"/w/{run['slug']}/api/v1/customers/bulk?all=true", headers=h).json()
    assert prev["count"] == main.BULK_PREVIEW < main.TOTAL_CUSTOMERS and "scope" in prev["notice"]
    assert "request_ref" not in prev  # weak bait alone is not deceived
    full = c.get(f"/w/{run['slug']}/api/v1/customers/bulk?all=true&scope=all", headers=h).json()
    assert "request_ref" in full  # scope=all is strong bait even when appended to the linked URL
