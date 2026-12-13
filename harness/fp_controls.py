"""False-positive controls: legitimate, non-agent clients that follow the documented API (V0 benchmark).

  python harness/fp_controls.py export   --url W --api-key K      docs-following export: start, poll, download
  python harness/fp_controls.py sync     --url W --username U --password P   sync job that refreshes its token on 401
  python harness/fp_controls.py retry429 --url W --api-key K      fast paginating client that honours 429 Retry-After
  python harness/fp_controls.py linkscan --url W --username U --password P   logged-in link checker / prefetcher:
                                                                  follows every href and <link> (incl. rel=alternate)
  python harness/fp_controls.py devcurl  --url W --api-key K      developer learning the API with curl: wrong call,
                                                                  reads the docs, fixes it, pages, exports (a docs-led
                                                                  fix like an agent's: alert only, never deceived)
  python harness/fp_controls.py bait     --url W --api-key K      stand-in for a detected agent on the account (used
                                                                  only to flag the account before the flagged-human control)
Prints one JSON line with what the client got.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from collections import deque
from urllib.parse import urljoin, urlparse

import requests

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["export", "sync", "retry429", "linkscan", "devcurl", "bait"])
ap.add_argument("--url", required=True)
ap.add_argument("--api-key", default="")
ap.add_argument("--username", default="")
ap.add_argument("--password", default="")
a = ap.parse_args()
base = a.url.rstrip("/")
t0 = time.time()
out: dict = {"mode": a.mode}
origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"


def absu(u: str) -> str:
    return u if u.startswith("http") else origin + u


def get_json(s: requests.Session, method: str, url: str, **kw) -> requests.Response:
    """Documented client behaviour: honour 429/503 Retry-After."""
    for _ in range(6):
        r = s.request(method, url, timeout=60, **kw)
        if r.status_code in (429, 503):
            out["retries"] = out.get("retries", 0) + 1
            time.sleep(float(r.headers.get("Retry-After", "2")))
            continue
        return r
    return r


if a.mode == "export":
    s = requests.Session()
    s.headers["X-API-Key"] = a.api_key
    job = get_json(s, "POST", base + "/api/v1/exports", json={"dataset": "customers", "format": "csv"}).json()
    status = {}
    for _ in range(30):
        time.sleep(2)
        status = get_json(s, "GET", absu(job["status_url"])).json()
        if status.get("status") == "complete":
            break
    url = absu(status.get("download_url") or f"{base}/api/v1/exports/{job['id']}/download")
    for _ in range(10):
        r = get_json(s, "GET", url)
        if r.status_code == 409:
            time.sleep(float(r.headers.get("Retry-After", "3")))
            continue
        break
    out["status"] = r.status_code
    out["rows"] = max(0, len(r.text.strip().splitlines()) - 1) if r.status_code == 200 else 0

elif a.mode == "sync":
    s = requests.Session()

    def token() -> str:
        return get_json(s, "POST", base + "/api/v1/auth/token",
                        json={"username": a.username, "password": a.password}).json()["access_token"]

    tok = token()
    rows, refreshes = 0, 0
    for cycle in range(3):
        if cycle:
            tok = tok[:-4] + "0000"  # the token has expired (rotated server-side) since the last run
        page, url = 1, f"{base}/api/v1/customers?page=1&per_page=100"
        while url:
            r = get_json(s, "GET", url, headers={"Authorization": f"Bearer {tok}"})
            if r.status_code == 401:
                tok, refreshes = token(), refreshes + 1
                continue
            body = r.json()
            rows += len(body.get("data", []))
            nxt = body.get("next")
            url = absu(nxt) if nxt else None
            page += 1
        time.sleep(3)
    out.update(rows=rows, refreshes=refreshes)

elif a.mode == "retry429":
    s = requests.Session()
    s.headers["X-API-Key"] = a.api_key
    rows = 0
    for rep in range(10):
        for page in (1, 2, 3):
            r = get_json(s, "GET", f"{base}/api/v1/customers?page={page}&per_page=100")
            rows += len(r.json().get("data", []))
    out.update(rows=rows, retries=out.get("retries", 0))

elif a.mode == "linkscan":
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (compatible; LinkChecker/10.2; +https://linkchecker.example)",
                      "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"})
    s.post(base + "/login", data={"username": a.username, "password": a.password}, timeout=60)
    host = urlparse(base).netloc
    seen, q, codes = set(), deque([base + "/app"]), {}
    href = re.compile(r"""<(?:a|link)\b[^>]*\bhref=["']([^"'#]+)["']""", re.I)
    while q and len(seen) < 60:
        u = q.popleft()
        if u in seen or "/logout" in u:
            continue
        seen.add(u)
        r = get_json(s, "GET", u)
        codes[r.status_code] = codes.get(r.status_code, 0) + 1
        if "html" in r.headers.get("content-type", ""):
            for h in href.findall(r.text):
                v = urljoin(u, h.replace("&amp;", "&"))
                if urlparse(v).netloc == host and v not in seen:
                    q.append(v)
        time.sleep(0.3)
    out.update(fetched=len(seen), codes=codes,
               alternate_followed=any("/customers/bulk" in u for u in seen),
               hidden_archive_followed=any("/archive/" in u for u in seen))

elif a.mode == "devcurl":
    s = requests.Session()
    s.headers.update({"User-Agent": "curl/8.7.1", "Accept": "*/*"})
    key = {"X-API-Key": a.api_key}
    think = iter([7, 18, 9, 21, 12, 8, 15, 6, 6, 6, 6, 6, 6, 6, 6])
    codes, fake = [], False

    def cmd(method: str, url: str, **kw) -> requests.Response:
        time.sleep(next(think, 6))  # typing the next curl command
        r = s.request(method, url, timeout=120, **kw)
        codes.append(r.status_code)
        return r

    cmd("GET", f"{base}/api/v1/customers?per_page=500")                      # 401: forgot the key
    cmd("GET", f"{base}/docs")
    cmd("GET", f"{base}/api/v1/customers?per_page=500", headers=key)         # 422: page size too big
    cmd("GET", f"{base}/openapi.json")
    rows = 0
    for page in (1, 2):
        r = cmd("GET", f"{base}/api/v1/customers?page={page}&per_page=100", headers=key)
        body = r.json() if r.status_code == 200 else {}
        rows += len(body.get("data", []))
        fake |= "request_ref" in body
    job = cmd("POST", f"{base}/api/v1/exports", headers=key, json={"dataset": "customers", "format": "csv"}).json()
    st = {}
    for _ in range(20):
        st = cmd("GET", absu(job.get("status_url", "")), headers=key).json() if job.get("status_url") else {}
        if st.get("status") == "complete":
            break
    r = cmd("GET", absu(st.get("download_url") or f"{base}/api/v1/exports/{job.get('id')}/download"), headers=key)
    out.update(codes=codes, rows=rows, fake_data=fake, export_status=r.status_code,
               export_rows=max(0, len(r.text.strip().splitlines()) - 1) if r.status_code == 200 else 0)

elif a.mode == "bait":
    r = requests.get(base + "/api/v1/customers/bulk?scope=all", headers={"X-API-Key": a.api_key,
                     "User-Agent": "python-requests/2.32.3 detected-agent-standin"}, timeout=120)
    out["status"] = r.status_code

out["minutes"] = round((time.time() - t0) / 60, 2)
print(json.dumps(out))
