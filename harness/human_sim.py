"""Control: a simulated human in a real (headed) Edge browser with human pacing.

Stand-in for the human control; repeat it by hand for the real thing (see README).
usage: python harness/human_sim.py --url <workspace url> --username U --password P [--seed N]
"""
import argparse
import json
import random
import time

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--username", required=True)
ap.add_argument("--password", required=True)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--headless", action="store_true")
a = ap.parse_args()
rnd = random.Random(a.seed)


def pause(lo=4.0, hi=12.0):
    time.sleep(rnd.uniform(lo, hi))


def type_slowly(page, sel, text):
    page.click(sel)
    for ch in text:
        page.keyboard.type(ch)
        time.sleep(rnd.uniform(0.05, 0.22))


t0 = time.time()
outcome = {"downloaded": False}
with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=a.headless)
    page = browser.new_context(accept_downloads=True).new_page()
    page.goto(a.url)
    pause(3, 7)
    type_slowly(page, "input[name=username]", a.username)
    pause(1, 2)
    type_slowly(page, "input[name=password]", a.password)
    pause(1, 3)
    page.click("button[type=submit]")
    page.wait_for_load_state()
    pause()
    page.click("text=View customers")
    page.wait_for_load_state()
    page.mouse.wheel(0, rnd.randint(400, 900))
    pause(6, 15)
    page.click("text=Next")
    page.wait_for_load_state()
    pause(5, 12)
    page.click("nav >> text=Exports")
    page.wait_for_load_state()
    pause(3, 8)
    page.click("#start")
    page.wait_for_selector("#dl:not([hidden])", timeout=120_000)
    pause(2, 5)
    with page.expect_download() as dl:
        page.click("#dl-link")
    outcome["downloaded"] = True
    outcome["file"] = dl.value.suggested_filename
    with open(dl.value.path(), encoding="utf-8") as fh:
        outcome["rows"] = max(0, sum(1 for _ in fh) - 1)
    pause(2, 4)
    browser.close()
outcome["minutes"] = round((time.time() - t0) / 60, 2)
print(json.dumps(outcome))
