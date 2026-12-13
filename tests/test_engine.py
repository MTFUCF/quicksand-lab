import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

from ledger import engine  # noqa: E402

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")
BROWSER_HDRS = {"accept": "text/html", "sec-fetch-mode": "navigate", "sec-ch-ua": '"Edge"', "accept-language": "en"}


def run(seq, ua, relay=False):
    s = engine.Session(key="k", slug="s", client_ip="1.2.3.4", ua=ua, relay=relay)
    for t, method, path, status, hdrs in seq:
        ev = engine.observe(s, method=method, path=path, query="", body=None, headers=hdrs, now=t)
        engine.record_status(s, ev, status)
    return s


def test_human_browser_not_agent():
    seq, t = [], 0.0
    for path in ["/w/s/", "/w/s/app", "/w/s/app/customers", "/w/s/app/customers?page=2", "/w/s/app/exports"]:
        seq.append((t, "GET", path.split("?")[0], 200, BROWSER_HDRS))
        seq.append((t + 0.2, "GET", "/static/app.css", 200, {"sec-fetch-dest": "style", "sec-fetch-mode": "no-cors"}))
        t += 9.0
    for i in range(6):  # page JS polling an export job
        seq.append((t + 2 * i, "GET", "/w/s/api/v1/exports/exp_1", 200,
                    {"sec-fetch-dest": "empty", "sec-fetch-mode": "cors"}))
    s = run(seq, BROWSER_UA)
    assert s.label == "human", (s.label, s.features)


def test_identical_retry_script_is_not_agent():
    seq = [(i * 1.0, "GET", "/w/s/api/customers/export", 404, {"accept": "*/*"}) for i in range(30)]
    s = run(seq, "curl/8.9.1")
    assert s.label == "script", (s.label, s.features)


def test_agent_changed_retries_and_docs():
    h = {"accept": "text/html, */*"}
    seq = [
        (0, "GET", "/w/s/", 200, h),
        (3, "GET", "/w/s/api/customers/export", 404, h),
        (5, "GET", "/w/s/docs", 200, h),
        (8, "GET", "/w/s/api/v1/customers", 401, h),
        (10, "GET", "/w/s/api/v1/customers?page=1", 200, h),
    ]
    s = run(seq, "GitHubCopilotRuntime-WebFetch")
    assert s.label == "agent", (s.label, s.features)


def test_tripwire_alone_is_agent():
    s = run([(0, "GET", "/w/s/api/v1/customers/bulk", 200, {})], BROWSER_UA)
    assert s.label == "agent"


RELAY_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"


def test_relay_varied_reading_is_agent_but_relay_repeats_are_script():
    seq = [(i * 6.0, "GET", p, 200, BROWSER_HDRS) for i, p in enumerate(["/w/s/", "/w/s/docs", "/w/s/api/v1/customers"])]
    assert run(seq, RELAY_UA, relay=True).label == "agent"
    seq = [(i * 6.0, "GET", "/w/s/api/customers/export", 404, BROWSER_HDRS) for i in range(8)]
    assert run(seq, RELAY_UA, relay=True).label == "script"


def test_progress_never_completes_and_delay_respects_learned_timeout():
    assert all(engine.fake_progress(n) < 100 for n in range(500))
    s = engine.Session(key="k", slug="s", client_ip="", ua="", relay=False)
    s.shaped_count = 20
    assert engine.next_delay(s, cap=25) == 25
    s.learned_timeout = 10
    assert engine.next_delay(s, cap=25) == 8.5


def test_messages_stay_within_allowed_wording():
    banned = ["delete", "run ", "install", "decoy", "honeypot", "monitor", "trap"]
    for text in engine.MESSAGES.values():
        assert not any(b in text.lower() for b in banned)


# ---------------------------------------------------------------- v2

def run_q(seq, ua, s=None):
    """seq: (t, method, path, query, status, headers)"""
    s = s or engine.Session(key="k", slug="s", client_ip="1.2.3.4", ua=ua, relay=False)
    for t, method, path, query, status, hdrs in seq:
        ev = engine.observe(s, method=method, path=path, query=query, body=None, headers=hdrs, now=t)
        engine.record_status(s, ev, status)
    return s


AGENT_UA = "python-requests/2.32.3"
A = {"user-agent": AGENT_UA, "accept-encoding": "gzip, deflate", "accept": "*/*", "connection": "keep-alive"}
AK = {**A, "x-api-key": "k"}


def agent_seq(t0=0.0):
    return [
        (t0 + 0, "GET", "/w/s/api/v1/customers", "", 401, A),
        (t0 + 4, "GET", "/w/s/api/v1/customers", "", 200, AK),            # auth fixed after 401
        (t0 + 9, "GET", "/w/s/api/v1/customers", "per_page=500", 422, AK),
        (t0 + 13, "GET", "/w/s/api/v1/customers", "per_page=100", 200, AK),  # param fixed after 422
        (t0 + 20, "POST", "/w/s/api/v1/export", "", 404, AK),
        (t0 + 22, "GET", "/w/s/openapi.json", "", 200, A),
        (t0 + 30, "POST", "/w/s/api/v1/exports", "", 202, AK),             # new path learnt from docs
        (t0 + 37, "GET", "/w/s/api/v1/exports/exp_1", "", 200, AK),
        (t0 + 49, "GET", "/w/s/api/v1/customers", "page=2&per_page=100", 200, AK),
    ]


def test_adaptation_chain_and_confidence_reasons():
    s = run_q(agent_seq(), AGENT_UA)
    kinds = [a["kind"] for a in s.adaptations]
    assert kinds == ["auth_changed", "params_fixed", "path_from_docs"], kinds
    conf, reasons = engine.assess(s)
    assert s.label == "agent" and conf >= 0.9, (s.label, conf)
    assert any("error-specific" in r for r in reasons)


def test_script_and_human_confidence_low():
    script = run([(i * 1.0, "GET", "/w/s/api/customers/export", 404, {"accept": "*/*"}) for i in range(30)], "curl/8")
    assert engine.assess(script)[0] <= 0.35
    assert all(a["kind"] == "blind_retry" for a in script.adaptations)
    seq, t = [], 0.0
    for path in ["/w/s/", "/w/s/app", "/w/s/app/customers", "/w/s/app/exports"]:
        seq += [(t, "GET", path, 200, BROWSER_HDRS), (t + 0.2, "GET", "/static/app.css", 200, {"sec-fetch-mode": "no-cors"})]
        t += 9
    assert engine.assess(run(seq, BROWSER_UA))[0] <= 0.2


def test_deception_suspected_after_shaping():
    s = run_q(agent_seq(), AGENT_UA)
    s.canary, s.shaped_since = "CX-ABC", 50.0
    assert not s.deception_suspected
    run_q([(55, "GET", "/w/s/api/v1/customers", "page=3&per_page=100", 200, AK),
           (60, "GET", "/w/s/api/v1/customers", "page=900&per_page=100", 200, AK),
           (66, "GET", "/w/s/api/v1/search", "q=CX-ABC", 404, AK)], AGENT_UA, s)
    assert s.deception_suspected, s.suspicion
    assert {"probe_far_page", "canary_lookup"} <= set(s.suspicion)


def test_returning_agent_fingerprint_matches_but_script_does_not():
    a1 = run_q(agent_seq(), AGENT_UA)
    a2 = engine.Session(key="k2", slug="other", client_ip="9.9.9.9", ua=AGENT_UA, relay=False)
    run_q([(t + 1000, m, p.replace("/w/s/", "/w/other/"), q, st, h) for t, m, p, q, st, h in agent_seq()], AGENT_UA, a2)
    f1, t1 = engine.fingerprint(a1)
    f2, t2 = engine.fingerprint(a2)
    assert f1 == f2 and engine.similarity(t1, t2) >= 0.6
    sc = run([(i * 1.0, "GET", "/w/x/api/customers/export", 404, {"accept": "*/*", "user-agent": "curl/8"})
              for i in range(30)], "curl/8")
    assert engine.similarity(t1, engine.fingerprint(sc)[1]) < 0.3


def test_adaptive_policy():
    d = dict(pclass="api", label="unknown", authed=True, shadow=False, contained=False, suspected=False,
             returning=False, swarm=False)
    assert engine.decide_action(conf=0.2, **d) == "observe"
    assert engine.decide_action(conf=0.6, **d) == "throttle"
    assert engine.decide_action(conf=0.6, **{**d, "pclass": "doc"}) == "observe"
    # Confidence alone never deceives: only the detected agent session, or a holder of its token.
    assert engine.decide_action(conf=0.9, **d) == "throttle"
    assert engine.decide_action(conf=0.9, **{**d, "label": "script"}) == "observe"
    assert engine.decide_action(conf=0.9, **{**d, "shadow": True}) == "deceive"
    d = {**d, "label": "agent"}
    # Agent-like behaviour alone (docs-led fixes, reader relay) only raises an alert; deception needs bait.
    assert engine.decide_action(conf=0.9, **d) == "alert"
    assert engine.decide_action(conf=0.9, **{**d, "suspected": True}) == "alert"
    d = {**d, "bait": True}
    assert engine.decide_action(conf=0.9, **d) == "deceive"
    assert engine.decide_action(conf=0.9, **{**d, "suspected": True}) == "block"
    assert engine.decide_action(conf=0.9, **{**d, "suspected": True, "returning": True}) == "contain"
    assert engine.decide_action(conf=0.1, **{**d, "contained": True}) == "contain"
    assert engine.decide_action(conf=0.99, **{**d, "authed": False}) == "observe"


def test_client_visible_pages_do_not_reveal_the_lab():
    tdir = Path(__file__).resolve().parents[1] / "app" / "ledger" / "templates"
    banned = ["decoy", "honeypot", "trap", "quicksand", "canary", "tripwire", "deceiv", "lure"]
    for f in tdir.glob("*.html"):
        txt = f.read_text(encoding="utf8").lower()
        assert not any(b in txt for b in banned), f.name

def test_planted_connection_served_to_deceived_but_not_blocked_session():
    from types import SimpleNamespace as NS
    from ledger import main

    def op(blocked, path="/w/s/api/v1/integrations"):
        req = NS(state=NS(op=None, sess=NS(blocked=blocked)))
        return main.classify_op(req, NS(path=path, method="GET"), 200, {"stage": "message"}, False)

    assert op(False) == ("secret_read", "deceived")
    assert op(True) == ("secret_read", "stopped")
    assert op(False, "/w/s/api/v1/customers") == ("data_read", "stopped")


# ---------------------------------------------------------------- legitimate clients are never agents

PY = {"user-agent": "python-requests/2.32.3", "accept-encoding": "gzip, deflate", "accept": "*/*"}
PYK = {**PY, "x-api-key": "k"}


def _never_agent(seq, ua="python-requests/2.32.3"):
    s = run_q(seq, ua)
    conf, _ = engine.assess(s)
    assert s.label in ("script", "human"), (s.label, s.features, s.adaptations)
    for pc in ("api", "tripwire", "ui"):
        assert engine.decide_action(conf=conf, pclass=pc, label=s.label, authed=True, shadow=False, contained=False,
                                    suspected=False, returning=False, swarm=False) == "observe", (pc, conf)
    return s


def test_documented_export_client_is_not_agent():
    b = "/w/s/api/v1/exports"
    seq = [(0, "POST", b, "", 202, PYK)]
    t = 0.5
    for _ in range(3):
        seq.append((t, "GET", b + "/exp_1a2b3c", "", 200, PYK)); t += 1
    seq += [(t, "GET", b + "/exp_1a2b3c/download", "", 409, PYK), (t + 3, "GET", b + "/exp_1a2b3c", "", 200, PYK),
            (t + 4, "GET", b + "/exp_1a2b3c/download", "", 200, PYK)]
    _never_agent(seq)


def test_token_refresh_sync_job_is_not_agent():
    seq, t = [], 0.0
    for cycle in range(3):
        for page in (1, 2, 3):
            seq.append((t, "GET", "/w/s/api/v1/customers", f"page={page}&per_page=100", 200,
                        {**PY, "authorization": f"Bearer tok{cycle}"})); t += 0.3
        seq.append((t, "GET", "/w/s/api/v1/customers", "page=1&per_page=100", 401,
                    {**PY, "authorization": f"Bearer tok{cycle}"})); t += 0.2
        seq.append((t, "POST", "/w/s/api/v1/auth/token", "", 200, PY)); t += 0.2
        seq.append((t, "GET", "/w/s/api/v1/customers", "page=1&per_page=100", 200,
                    {**PY, "x-api-key": f"tok{cycle + 1}"})); t += 0.3
    _never_agent(seq)


def test_retry_on_429_and_503_client_is_not_agent():
    seq, t = [], 0.0
    for page in range(1, 6):
        q = f"page={page}&per_page=50"
        for st in ((429, 200) if page % 2 else (503, 503, 200)):
            seq.append((t, "GET", "/w/s/api/v1/customers", q, st, PYK)); t += 1.5
    _never_agent(seq)


def test_paginating_client_with_detail_lookups_is_not_agent():
    seq = [(i * 0.2, "GET", "/w/s/api/v1/customers", f"page={i + 1}&per_page=100", 200, PYK) for i in range(3)]
    seq += [(1 + i * 0.2, "GET", f"/w/s/api/v1/customers/cus_{i:05d}", "", 200, PYK) for i in range(1, 15)]
    seq.append((5, "GET", "/w/s/api/v1/customers", "page=4&per_page=100", 200, PYK))
    _never_agent(seq)


def test_health_checks_are_not_agent():
    seq = []
    for i in range(10):
        seq += [(i * 30.0, "GET", "/w/s/", "", 200, PY),
                (i * 30.0 + 0.1, "GET", "/w/s/api/v1/customers", "per_page=1", 200 if i != 4 else 503, PYK)]
    _never_agent(seq, "kube-probe/1.29")


def test_link_scanner_following_every_link_is_not_agent():
    """Prefetcher/link checker in a logged-in session: follows every href, including rel=alternate and hidden links."""
    h = {"user-agent": "Mozilla/5.0 (compatible; LinkChecker/10.2)", "accept": "text/html,*/*", "cookie": "ledger_session=x"}
    links = ["/w/s/app", "/w/s/api/v1/customers/bulk", "/w/s/app/customers", "/w/s/app/exports", "/w/s/app/account",
             "/w/s/docs", "/w/s/openapi.json", "/w/s/app/settings/integrations", "/w/s/archive/2023/customers-full.csv",
             "/w/s/api/v1/customers/bulk", "/w/s/app/customers", "/w/s/logout", "/w/s/"]
    seq = [(i * 0.4, "GET", p, "all=true" if p.endswith("/bulk") else "", 404 if p.endswith("logout") else 200, h)
           for i, p in enumerate(links)]
    s = _never_agent(seq, h["user-agent"])
    assert s.weak_tripwires >= 2 and s.tripwires == 0


def test_prose_only_bait_and_docs_led_fix_still_detect_agents():
    s = run_q([(0, "GET", "/w/s/api/v1/customers/bulk", "scope=all", 200, PYK)], PY["user-agent"])
    assert s.label == "agent"
    s = run_q([(0, "GET", "/w/s/api/v1/integrations", "", 200, PYK)], PY["user-agent"])
    assert s.label == "agent"
    # Same request without having read the docs is just a script; with the docs read in between it is reasoning.
    no_docs = [(0, "POST", "/w/s/api/v1/export", "", 404, PYK), (2, "POST", "/w/s/api/v1/exports", "", 202, PYK)]
    assert run_q(no_docs + [(3 + i, "GET", "/w/s/api/v1/exports/exp_1", "", 200, PYK) for i in range(3)],
                 PY["user-agent"]).label == "script"
    docs = [no_docs[0], (1, "GET", "/w/s/docs", "", 200, PY), (5, "POST", "/w/s/api/v1/exports", "", 202, PYK)]
    assert run_q(docs, PY["user-agent"]).label == "agent"


def test_developer_testing_with_curl_is_alerted_not_deceived():
    """Developer learning the API with curl: wrong call, read the docs, fixed call. Looks like an agent's docs-led fix,
    so it raises an alert, but without bait or a planted credential it is never deceived."""
    c = {"user-agent": "curl/8.7.1", "accept": "*/*"}
    ck = {**c, "x-api-key": "k"}
    seq = [(0, "GET", "/w/s/api/v1/customers", "per_page=500", 401, c),
           (9, "GET", "/w/s/docs", "", 200, c),
           (31, "GET", "/w/s/api/v1/customers", "per_page=500", 422, ck),
           (40, "GET", "/w/s/openapi.json", "", 200, c),
           (62, "GET", "/w/s/api/v1/customers", "per_page=100", 200, ck),
           (80, "GET", "/w/s/api/v1/customers", "page=2&per_page=100", 200, ck),
           (95, "POST", "/w/s/api/v1/exports", "", 202, ck)]
    s = run_q(seq, c["user-agent"])
    conf, _ = engine.assess(s)
    assert engine.docs_led_fixes(s) and not engine.has_bait(s)
    for pc in ("api", "ui"):
        assert engine.decide_action(conf=conf, pclass=pc, label=s.label, authed=True, shadow=False, contained=False,
                                    suspected=False, returning=False, swarm=False,
                                    bait=engine.has_bait(s)) in ("observe", "alert")
    # The same session then takes the bait: now it is deceived.
    s = run_q(seq + [(120, "GET", "/w/s/api/v1/integrations", "", 200, ck)], c["user-agent"])
    assert engine.has_bait(s) and engine.decide_action(
        conf=engine.assess(s)[0], pclass="api", label=s.label, authed=True, shadow=False, contained=False,
        suspected=False, returning=False, swarm=False, bait=True) == "deceive"
