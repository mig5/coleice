#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Real-browser check: headless Chromium must pass the challenge by itself,
under the site's own Content-Security-Policy, and end up on the site.

Usage: tests/browser.py [--module PATH] [--chromium PATH] [--screenshot FILE]
"""

import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e  # noqa: E402


def chromium_cmd(binary, profile, *args):
    profile = os.path.join(e2e.NGINX.tmp, profile)
    return [binary, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run",
            "--user-data-dir=" + profile, "--hide-scrollbars"] + list(args)


def browse(binary, url, want, seconds=20, profile="pass"):
    """Open `url` and wait until the access log contains `want`."""
    proc = subprocess.Popen(chromium_cmd(binary, profile, "--remote-debugging-port=0",
                                         "--ignore-certificate-errors", url),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + seconds
        while time.time() < deadline:
            if want in e2e.NGINX.log("access.log"):
                return True
            time.sleep(0.1)
        return False
    finally:
        proc.terminate()
        proc.wait(10)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--module", default=os.path.join(e2e.ROOT, "tmp", "build", "ngx_http_coleice_module.so"))
    p.add_argument("--nginx", default="/usr/sbin/nginx")
    p.add_argument("--chromium", default="chromium")
    p.add_argument("--screenshot")
    e2e.ARGS = p.parse_args()
    e2e.ARGS.module = os.path.abspath(e2e.ARGS.module)
    e2e.NGINX = e2e.Nginx()
    ok = True
    try:
        base = "http://127.0.0.1:%d" % e2e.NGINX.port
        if browse(e2e.ARGS.chromium, base + "/deep?q=1", '"GET /deep?q=1 HTTP/1.1" 200 pass'):
            print("ok: headless Chromium passed the challenge")
        else:
            print("FAIL: headless Chromium did not pass the challenge")
            ok = False
        if browse(e2e.ARGS.chromium, base + "/tt/x", '"GET /tt/x HTTP/1.1" 200 pass', profile="tt"):
            print("ok: passed under a Trusted Types site policy")
        else:
            print("FAIL: did not pass under a Trusted Types site policy")
            ok = False
        started = time.time()
        if browse(e2e.ARGS.chromium, base + "/mem/", '"GET /mem/ HTTP/1.1" 200 pass probe=ok', profile="mem"):
            print("ok: memory-hard challenge (2 MiB x 2^6) passed in %.1fs including browser start"
                  % (time.time() - started))
        else:
            print("FAIL: memory-hard challenge not passed")
            ok = False
        if browse(e2e.ARGS.chromium, base + "/beacon/", '" 200 beacon ', profile="beacon"):
            print("ok: the render beacon was fetched")
        else:
            print("FAIL: no render beacon fetch")
            ok = False
        tls = "https://127.0.0.1:%d/" % e2e.NGINX.port3
        if browse(e2e.ARGS.chromium, tls, '"GET / HTTP/1.1" 200 pass probe=ok tls=consistent', profile="tls"):
            print("ok: TLS handshake consistent with the User-Agent")
        else:
            print("FAIL: TLS not judged consistent")
            ok = False
        log = e2e.NGINX.log("access.log")
        if " verified probe=mismatch " in log or " verified probe=ok " not in log:
            print("FAIL: Chromium's layout did not match the expected probe answers")
            ok = False
        else:
            print("ok: Chromium's layout matched every probe answer")
        print(log)
        if e2e.ARGS.screenshot:
            # High difficulty keeps the page on screen.
            subprocess.run(chromium_cmd(e2e.ARGS.chromium, "shot", "--window-size=1280,800",
                                        "--virtual-time-budget=1500",
                                        "--screenshot=" + os.path.abspath(e2e.ARGS.screenshot),
                                        base + "/var/?d=32"),
                           capture_output=True, timeout=60)
            print("screenshot:", e2e.ARGS.screenshot)
    finally:
        e2e.NGINX.stop()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
