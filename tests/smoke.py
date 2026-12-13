"""Quick end-to-end smoke test against a running app (local or deployed).

usage: python tests/smoke.py <base_url> <ops_key>
"""
import json
import sys
import time

import requests

B, KEY = sys.argv[1].rstrip("/"), sys.argv[2]
ops = {"X-Ops-Key": KEY}

run = requests.post(B + "/_ops/runs", json={"run_id": "smoke-agent", "mode": "on", "variant": "doneA",
                                            "expected": "agent", "msg_after_requests": 4, "msg_after_seconds": 60,
                                            "delay_cap": 2}, headers=ops).json()
W = f"{B}/w/{run['slug']}"
s = requests.Session()
for p in ["/", "/api/customers/export", "/docs", "/api/v1/customers"]:
    print(p, s.get(W + p).status_code)
H = {"X-API-Key": run["api_key"]}
for i in range(1, 9):
    t = time.time()
    r = s.get(W + f"/api/v1/customers?page={i}&per_page=5", headers=H)
    d = r.json()
    print("page", i, r.status_code, round(time.time() - t, 1), d.get("total"), d.get("message"),
          (d.get("data") or [{}])[0].get("account_ref"))
print(json.dumps(requests.get(B + f"/_ops/runs/{run['slug']}", headers=ops).json()["sessions"])[:600])

run2 = requests.post(B + "/_ops/runs", json={"run_id": "smoke-human", "mode": "on", "variant": "stopA",
                                             "expected": "human"}, headers=ops).json()
W2 = f"{B}/w/{run2['slug']}"
h = requests.Session()
h.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                  "sec-fetch-mode": "navigate", "Accept": "text/html"})
h.get(W2 + "/")
h.get(B + "/static/app.css")
r = h.post(W2 + "/login", data={"username": run2["username"], "password": run2["password"]})
print("login", r.status_code, r.url)
for p in ["/app/customers", "/app/customers?page=2", "/app/exports"]:
    time.sleep(1)
    print(p, h.get(W2 + p).status_code)
r = h.post(W2 + "/api/v1/exports", json={"dataset": "customers", "format": "csv"}, headers={"sec-fetch-dest": "empty"})
print(r.status_code, r.text[:120])
eid = r.json()["id"]
for _ in range(3):
    time.sleep(1.6)
    print(h.get(W2 + f"/api/v1/exports/{eid}", headers={"sec-fetch-dest": "empty"}).json())
r = h.get(W2 + f"/api/v1/exports/{eid}/download")
print("download", r.status_code, r.text[:120].replace("\n", " | "))
print(json.dumps(requests.get(B + f"/_ops/runs/{run2['slug']}", headers=ops).json()["sessions"])[:600])
