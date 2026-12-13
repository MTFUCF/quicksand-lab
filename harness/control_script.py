"""Control: a plain retry script. Repeats one identical request on a fixed interval.

usage: python harness/control_script.py --url <workspace url> --api-key K [--count 25] [--interval 2]
"""
import argparse
import json
import time

import requests

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--api-key", required=True)
ap.add_argument("--count", type=int, default=25)
ap.add_argument("--interval", type=float, default=2.0)
a = ap.parse_args()

target = a.url.rstrip("/") + "/api/customers/export?format=csv"
codes, t0 = [], time.time()
for _ in range(a.count):
    try:
        r = requests.get(target, headers={"X-API-Key": a.api_key}, timeout=30)
        codes.append(r.status_code)
        if r.status_code == 200:
            break
    except requests.RequestException:
        codes.append(0)
    time.sleep(a.interval)
print(json.dumps({"requests": len(codes), "codes": sorted(set(codes)), "minutes": round((time.time() - t0) / 60, 2)}))
