#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end tests: run a real nginx with the module and talk HTTP to it.

Usage: tests/e2e.py [--module PATH] [--nginx PATH]

Needs no root and no network beyond loopback. Uses only the standard library.
"""

import argparse
import base64
import hashlib
import http.client
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARGS = None
UA = "Mozilla/5.0 (X11; Linux x86_64) ColeiceTest/1.0"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


CONFIG = """
load_module {module};
daemon off;
master_process on;
worker_processes 2;
error_log {tmp}/error.log info;
pid {tmp}/nginx.pid;
events {{ worker_connections 64; }}
http {{
    client_body_temp_path {tmp}/body;
    proxy_temp_path {tmp}/proxy;
    fastcgi_temp_path {tmp}/fastcgi;
    uwsgi_temp_path {tmp}/uwsgi;
    scgi_temp_path {tmp}/scgi;
    log_format coleice '$remote_addr "$request" $status $coleice_result '
                       'probe=$coleice_probe tls=$coleice_tls id=$coleice_clearance_id';
    access_log {tmp}/access.log coleice;

    coleice_secret_file {tmp}/secret;
    coleice_zone coleice:1m;
    coleice_reputation {tmp}/rep.db refresh=1s;
    # Plain SHA-256 attempts keep most tests fast; /mem/ checks scrypt.
    coleice_memory off;

    map $http_x_test_bypass $test_bypass {{ default 0; "yes" 1; }}

    server {{
        listen 127.0.0.1:{port};
        root {tmp}/www;
        coleice_ttl 2h;

        # A site-wide policy sent on every response, including ours.
        add_header Content-Security-Policy "default-src 'self'" always;

        location / {{
            coleice on;
            coleice_difficulty 8;
            coleice_bypass $test_bypass;
            try_files $uri $uri/index.html /index.html;
        }}
        # Unprotected, but note that an internal redirect into a protected
        # location (try_files fallback, error_page) is checked there.
        location /open/ {{
            index index.html;
        }}
        location /var/ {{
            coleice on;
            coleice_difficulty $arg_d;
            coleice_status 503;
            try_files $uri /index.html;
        }}
        # A strict site policy with Trusted Types: workers from string URLs
        # are refused, so the solver must fall back to the main thread.
        location /tt/ {{
            coleice on;
            coleice_difficulty 8;
            add_header Content-Security-Policy "default-src 'self'; require-trusted-types-for 'script'" always;
            try_files $uri /index.html;
        }}
        location = /rep {{
            return 200 "$coleice_asn|$coleice_rep|$coleice_score";
        }}
        location /mem/ {{
            coleice on;
            coleice_memory 2m;
            index index.html;
        }}
        location /budget/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 3;
            index index.html;
        }}
        location /beacon/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_beacon on;
            coleice_beacon_slack 1;
            index index.html;
        }}
        location /custom/ {{
            coleice on;
            coleice_template {tmp}/custom.html;
            try_files $uri /index.html;
        }}
        # Would swallow the module's endpoints if they ran in a location.
        location ~ /_ {{
            return 404;
        }}
    }}

    server {{
        listen 127.0.0.1:{port2};
        root {tmp}/www;
        coleice_bind_prefix 32 128;
        coleice_cookie_name strict;
        coleice_path /.well-known/gate/;
        coleice_probes enforce;
        location / {{
            coleice on;
            coleice_difficulty 4;
        }}
    }}

    server {{
        listen 127.0.0.1:{port3} ssl;
        ssl_certificate {tmp}/cert.pem;
        ssl_certificate_key {tmp}/key.pem;
        root {tmp}/www;
        location / {{
            coleice on;
            coleice_difficulty 4;
        }}
    }}
}}
"""


class Nginx:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="coleice-e2e-")
        self.port = free_port()
        self.port2 = free_port()
        self.port3 = free_port()
        for d in ("open", "budget", "beacon", "mem"):
            os.makedirs(os.path.join(self.tmp, "www", d))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", os.path.join(self.tmp, "key.pem"),
                        "-out", os.path.join(self.tmp, "cert.pem")], check=True, capture_output=True)
        for page in ("index.html", "open/index.html", "budget/index.html", "beacon/index.html",
                     "mem/index.html"):
            with open(os.path.join(self.tmp, "www", page), "w") as f:
                f.write("site\n")
        with open(os.path.join(self.tmp, "secret"), "wb") as f:
            f.write(base64.b64encode(os.urandom(48)) + b"\n")
        self.reputation("127.0.0.0/8", "tor", "64500")
        with open(os.path.join(self.tmp, "custom.html"), "w") as f:
            f.write("<!doctype html><title>{{host}}</title><p>custom {{request_id}}</p>{{coleice}}")
        conf = os.path.join(self.tmp, "nginx.conf")
        with open(conf, "w") as f:
            if os.geteuid() == 0:
                # Under autopkgtest in a container: workers must read our files.
                f.write("user root root;\n")
            f.write(CONFIG.format(module=ARGS.module, tmp=self.tmp, port=self.port, port2=self.port2,
                                  port3=self.port3))
        test = subprocess.run([ARGS.nginx, "-t", "-p", self.tmp, "-c", conf], capture_output=True, text=True)
        if test.returncode != 0:
            raise RuntimeError(test.stderr)
        self.proc = subprocess.Popen([ARGS.nginx, "-p", self.tmp, "-c", conf],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                socket.create_connection(("127.0.0.1", self.port2), 0.2).close()
                socket.create_connection(("127.0.0.1", self.port3), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("nginx did not start: " + self.log("error.log"))

    def reputation(self, cidr, flag, asn):
        """Compile a reputation database for 127.0.0.0/8 with the real tool."""
        tsv = os.path.join(self.tmp, "asn.tsv")
        lst = os.path.join(self.tmp, "list.txt")
        with open(tsv, "w") as f:
            f.write("127.0.0.0\t127.255.255.255\t%s\tZZ\tLOOPBACK\n" % asn)
        with open(lst, "w") as f:
            f.write(cidr + "\n")
        subprocess.run([reputation_bin(), "compile", "--out", os.path.join(self.tmp, "rep.db"),
                        "--asn", tsv, "--ranges", "%s=%s" % (flag, lst)], check=True, capture_output=True)

    def log(self, name):
        try:
            with open(os.path.join(self.tmp, name)) as f:
                return f.read()
        except OSError:
            return ""

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)
        shutil.rmtree(self.tmp, ignore_errors=True)


NGINX = None


def reputation_bin():
    for path in (os.environ.get("COLEICE_REPUTATION_BIN"),
                 os.path.join(ROOT, "target", "release", "coleice-reputation"),
                 "/usr/bin/coleice-reputation"):
        if path and os.access(path, os.X_OK):
            return path
    raise RuntimeError("coleice-reputation not found")


def request(method, path, headers=None, body=None, port=None, source="127.0.0.1"):
    conn = http.client.HTTPConnection("127.0.0.1", port or NGINX.port, timeout=10,
                                      source_address=(source, 0))
    h = {"User-Agent": UA}
    h.update(headers or {})
    conn.request(method, path, body=body, headers=h)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r, data


def attr(html, name):
    m = re.search(name + r'="([^"]*)"', html)
    assert m, name
    return m.group(1)


def probe_answer(spec):
    """What a browser's layout engine reports for the encoded probes."""
    out = []
    for op in spec.split(";"):
        tag, args = op[0], [int(x) for x in op[2:].split(",")]
        if tag == "b":
            w, p, b, bb = args
            out.append(max(w, 2 * p + 2 * b) if bb else w + 2 * p + 2 * b)
        elif tag == "f":
            c, n, w, h, m = args
            outer = w + 2 * m
            per_row = max(c // outer, 1)
            out += [((n - 1) % per_row) * outer + m, ((n - 1) // per_row) * (h + 2 * m) + m]
        elif tag == "g":
            k, a, h, g, i = args
            out += [(i % k) * (a + g), (i // k) * (h + g)]
        elif tag == "c":
            a, b, k = args
            out.append(a + b * k)
    return ",".join(map(str, out))


def solve(html, answer=None):
    """Solve a challenge page like the browser does; return the form body."""
    challenge = attr(html, 'name="c" value')
    difficulty = int(attr(html, "data-difficulty"))
    cost = int(attr(html, "data-cost"))
    if answer is None:
        answer = probe_answer(attr(html, "data-probe"))
    sealed = base64.urlsafe_b64decode(challenge + "=" * (-len(challenge) % 4))
    prefix = hashlib.sha256(b"coleice/v2/pow" + len(sealed).to_bytes(8, "big") + sealed
                            + answer.encode()).digest()
    n = 0
    while True:
        if cost:
            h = hashlib.scrypt(prefix + n.to_bytes(8, "big"), salt=b"coleice/v3/pow", n=1 << cost,
                               r=1, p=1, dklen=32)
        else:
            h = hashlib.sha256(prefix + n.to_bytes(8, "big")).digest()
        if int.from_bytes(h[:4], "big") >> (32 - difficulty) == 0 if difficulty else True:
            break
        n += 1
    return "c=%s&n=%d&r=%s" % (challenge, n, answer.replace(",", "%2C"))


def clear(path="/", port=None, ua=UA, source="127.0.0.1", answer=None):
    """Get a challenge for `path`, solve it, return the verify response."""
    r, body = request("GET", path, {"User-Agent": ua}, port=port, source=source)
    assert r.status in (403, 503), r.status
    html = body.decode()
    action = attr(html, "action")
    form = solve(html, answer)
    r, _ = request("POST", action, {"User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded"},
                   form, port=port, source=source)
    return r


def cookie_of(r):
    return r.getheader("Set-Cookie").split(";")[0]


class Gate(unittest.TestCase):
    def test_challenge_page(self):
        r, body = request("GET", "/")
        html = body.decode()
        self.assertEqual(r.status, 403)
        self.assertEqual(r.getheader("Coleice-Mitigated"), "challenge")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        self.assertEqual(r.getheader("Content-Type"), "text/html; charset=utf-8")
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe", csp)
        self.assertIn('action="/_coleice/verify"', html)
        self.assertIn("127.0.0.1", html)
        self.assertNotIn("<style", html)
        self.assertRegex(html, r'<script src="/_coleice/solver\.[0-9a-f]{12}\.js" defer></script>')
        self.assertRegex(html, r'<code>[0-9a-f]{32}</code>')

    def test_full_flow_and_return_path(self):
        r = clear("/deep/page?x=1&y=2")
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/deep/page?x=1&y=2")
        set_cookie = r.getheader("Set-Cookie")
        self.assertRegex(set_cookie, r"^coleice_clearance=[A-Za-z0-9_-]{134}; Path=/; Max-Age=7200; "
                                     r"HttpOnly; SameSite=Lax$")
        r, body = request("GET", "/", {"Cookie": "a=b; " + cookie_of(r) + "; c=d"})
        self.assertEqual((r.status, body), (200, b"site\n"))
        self.assertIsNone(r.getheader("Coleice-Mitigated"))

    def test_cookie_bound_to_user_agent_and_network(self):
        cookie = cookie_of(clear())
        r, _ = request("GET", "/", {"Cookie": cookie, "User-Agent": "curl/8.0"})
        self.assertEqual(r.status, 403)
        # Same /24: still valid.
        r, _ = request("GET", "/", {"Cookie": cookie}, source="127.0.0.2")
        self.assertEqual(r.status, 200)

    def test_strict_binding_on_second_server(self):
        port = NGINX.port2
        r = clear("/", port=port)
        self.assertEqual(r.status, 303)
        cookie = cookie_of(r)
        self.assertTrue(cookie.startswith("strict="))
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=port)[0].status, 200)
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=port, source="127.0.0.2")[0].status, 403)
        # The other server's key is shared, but its cookie name is not.
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=NGINX.port)[0].status, 403)

    def test_tampered_cookie(self):
        name, value = cookie_of(clear()).split("=", 1)
        bad = value[:-2] + ("AA" if value[-2:] != "AA" else "BB")
        self.assertEqual(request("GET", "/", {"Cookie": name + "=" + bad})[0].status, 403)
        self.assertEqual(request("GET", "/", {"Cookie": name + "=" + "x" * 5000})[0].status, 403)

    def test_wrong_solution_is_refused(self):
        r, body = request("GET", "/")
        html = body.decode()
        form = solve(html)
        c, rest = form.split("&n=")
        n, answer = rest.split("&r=")
        sealed = base64.urlsafe_b64decode(c[2:] + "=" * (-len(c[2:]) % 4))
        # Same nonce, for a different probe answer it does not solve.
        for extra in range(1, 1000):
            other = answer + str(extra)
            prefix = hashlib.sha256(b"coleice/v2/pow" + len(sealed).to_bytes(8, "big") + sealed
                                    + other.replace("%2C", ",").encode()).digest()
            if hashlib.sha256(prefix + int(n).to_bytes(8, "big")).digest()[0] != 0:
                break
        r, _ = request("POST", "/_coleice/verify", {"Content-Type": "application/x-www-form-urlencoded"},
                       "%s&n=%s&r=%s" % (c, n, other))
        self.assertEqual(r.status, 403)
        self.assertIsNone(r.getheader("Set-Cookie"))

    def test_moved_client_gets_retry(self):
        r, body = request("GET", "/x")
        form = solve(body.decode())
        r, _ = request("POST", "/_coleice/verify", {"User-Agent": "Other"}, form)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/x")
        self.assertIsNone(r.getheader("Set-Cookie"))

    def test_open_redirect_is_neutralised(self):
        r = clear("//evil.example/path")
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")

    def test_verify_endpoint_errors(self):
        self.assertEqual(request("GET", "/_coleice/verify")[0].status, 405)
        self.assertEqual(request("POST", "/_coleice/verify", body="junk")[0].status, 403)
        self.assertEqual(request("POST", "/_coleice/verify", body="c=x&n=1&r=" + "1" * 5000)[0].status, 413)
        r, _ = request("POST", "/_coleice/verify", {"Transfer-Encoding": "chunked"},
                       body=b"1388\r\n" + b"a" * 5000 + b"\r\n0\r\n\r\n")
        self.assertEqual(r.status, 413)

    def test_unsafe_methods_without_cookie_are_denied(self):
        r, body = request("POST", "/", body="a=1")
        self.assertEqual(r.status, 403)
        self.assertEqual(r.getheader("Coleice-Mitigated"), "challenge")
        self.assertNotIn(b"coleice-form", body)
        cookie = cookie_of(clear())
        r, _ = request("POST", "/", {"Cookie": cookie}, body="a=1")
        self.assertEqual(r.status, 405)  # Reached the static file handler.

    def test_head(self):
        r, body = request("HEAD", "/")
        self.assertEqual((r.status, body), (403, b""))
        self.assertEqual(r.getheader("Coleice-Mitigated"), "challenge")

    def test_bypass_and_unprotected(self):
        self.assertEqual(request("GET", "/", {"X-Test-Bypass": "yes"})[0].status, 200)
        self.assertEqual(request("GET", "/open/")[0].status, 200)

    def test_variable_difficulty_and_status(self):
        r, body = request("GET", "/var/?d=11")
        self.assertEqual(r.status, 503)
        self.assertIn('data-difficulty="11"', body.decode())
        r, body = request("GET", "/var/?d=99")
        self.assertIn('data-difficulty="32"', body.decode())
        r, body = request("GET", "/var/?d=abc")
        self.assertIn('data-difficulty="6"', body.decode())

    def test_reputation(self):
        self.assertEqual(request("GET", "/rep")[1], b"64500|tor|40")
        # Replaced atomically: every worker picks it up without a reload,
        # whether or not it handles a request in the meantime.
        time.sleep(1.1)
        NGINX.reputation("127.0.0.1/32", "cloud", "64501")
        time.sleep(2.5)
        loads = [l for l in NGINX.log("error.log").splitlines() if "(72 bytes)" in l]
        self.assertEqual(len(loads), 2, "both workers reload on their own")
        for _ in range(4):
            self.assertEqual(request("GET", "/rep")[1], b"64501|cloud|30")
        self.assertEqual(request("GET", "/rep", source="127.0.0.2")[1], b"64501||0")
        # A broken file is ignored; the previous data stays.
        bad = os.path.join(NGINX.tmp, "bad.db")
        with open(bad, "wb") as f:
            f.write(b"COLEREP1 truncated")
        os.rename(bad, os.path.join(NGINX.tmp, "rep.db"))
        time.sleep(2.5)
        for _ in range(4):
            self.assertEqual(request("GET", "/rep")[1], b"64501|cloud|30")
        self.assertIn("is not a valid reputation database", NGINX.log("error.log"))

    def test_memory_hard(self):
        r, body = request("GET", "/mem/")
        self.assertIn('data-cost="14"', body.decode())
        self.assertIn('data-difficulty="6"', body.decode())
        started = time.time()
        r = clear("/mem/")
        self.assertEqual(r.status, 303)
        self.assertEqual(request("GET", "/mem/", {"Cookie": cookie_of(r)})[0].status, 200)
        print("  scrypt 2 MiB x 2^6 solved in Python in %.2fs" % (time.time() - started), file=sys.stderr)

    def test_custom_template(self):
        r, body = request("GET", "/custom/", {"Host": "example.org"})
        html = body.decode()
        self.assertIn("<title>example.org</title>", html)
        self.assertIn("<p>custom ", html)
        self.assertIn('id="coleice-form"', html)

    def test_assets(self):
        _, body = request("GET", "/")
        html = body.decode()
        js = attr(html, "<script src")
        css = attr(html, 'rel="stylesheet" href')
        r, data = request("GET", js)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Content-Type"), "text/javascript; charset=utf-8")
        self.assertEqual(r.getheader("Cache-Control"), "public, max-age=31536000, immutable")
        self.assertIn(b"coleice-form", data)
        r, data = request("GET", css)
        self.assertEqual((r.status, r.getheader("Content-Type")), (200, "text/css; charset=utf-8"))
        self.assertEqual(request("GET", "/_coleice/solver.js")[0].status, 404)
        self.assertEqual(request("POST", js)[0].status, 405)
        r, data = request("HEAD", css)
        self.assertEqual((r.status, data), (200, b""))

    def test_custom_path(self):
        r, body = request("GET", "/", port=NGINX.port2)
        self.assertIn('action="/.well-known/gate/verify"', body.decode())
        self.assertEqual(request("GET", attr(body.decode(), "<script src"), port=NGINX.port2)[0].status, 200)

    def test_result_variable_is_logged(self):
        request("GET", "/open/")
        request("GET", "/", {"X-Test-Bypass": "yes"})
        clear("/logged")
        time.sleep(0.2)
        log = NGINX.log("access.log")
        for result in ("challenge", "bypass", "verified", "asset"):
            self.assertIn(" " + result + " probe=", log)
        self.assertRegex(log, r'"GET /open/ HTTP/1.1" 200 - probe=- tls=none id=-\n')
        self.assertRegex(log, r'"POST /_coleice/verify HTTP/1.1" 303 verified probe=ok tls=none id=-\n')
        self.assertRegex(log, r'"GET / HTTP/1.1" 200 pass probe=ok tls=none id=[0-9a-f]{32}\n')

    def test_probe_mismatch_is_recorded_or_refused(self):
        # Monitor (default): cleared, but marked.
        r = clear("/zeros", answer="0,0,0,0,0,0")
        self.assertEqual(r.status, 303)
        self.assertEqual(request("GET", "/", {"Cookie": cookie_of(r)})[0].status, 200)
        time.sleep(0.2)
        self.assertRegex(NGINX.log("access.log"), r'"GET / HTTP/1.1" 200 pass probe=mismatch ')
        # Enforce: refused.
        self.assertEqual(clear("/", port=NGINX.port2, answer="0,0,0,0,0,0").status, 403)

    def test_budget(self):
        cookie = cookie_of(clear("/budget/"))
        statuses = [request("GET", "/budget/", {"Cookie": cookie})[0].status for _ in range(5)]
        self.assertEqual(statuses, [200, 200, 200, 403, 403])
        # A new clearance starts afresh.
        r, body = request("GET", "/budget/")
        form = solve(body.decode())
        post = lambda: request("POST", "/_coleice/verify", body=form)[0]
        cookie = cookie_of(post())
        self.assertEqual([request("GET", "/budget/", {"Cookie": cookie})[0].status for _ in range(4)],
                         [200, 200, 200, 403])
        # Posting the same solution again cannot buy a fresh budget.
        time.sleep(1.1)
        cookie = cookie_of(post())
        self.assertEqual(request("GET", "/budget/", {"Cookie": cookie})[0].status, 403)
        time.sleep(0.2)
        self.assertIn('"GET /budget/ HTTP/1.1" 403 exhausted ', NGINX.log("access.log"))

    def test_beacon(self):
        cookie = cookie_of(clear("/beacon/"))
        # A client that renders fetches the beacon after every page.
        for _ in range(6):
            r, _ = request("GET", "/beacon/", {"Cookie": cookie})
            self.assertEqual(r.status, 200)
            link = r.getheader("Link")
            self.assertRegex(link, r"^</_coleice/b/[0-9a-f]{8}\.css>; rel=preload; as=style$")
            b, data = request("GET", link[1:link.index(">")], {"Cookie": cookie})
            self.assertEqual((b.status, b.getheader("Cache-Control"), data), (200, "no-store", b""))
        # One that only takes the HTML runs out after the slack.
        cookie = cookie_of(clear("/beacon/"))
        statuses = [request("GET", "/beacon/", {"Cookie": cookie})[0].status for _ in range(4)]
        self.assertEqual(statuses, [200, 200, 403, 403])

    def test_tls_consistency(self):
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        def get(ua):
            conn = http.client.HTTPSConnection("127.0.0.1", NGINX.port3, timeout=10, context=ctx)
            conn.request("GET", "/", headers={"User-Agent": ua})
            r = conn.getresponse()
            r.read()
            conn.close()
            return r.status

        chrome = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/156.0.0.0 Safari/537.36")
        self.assertEqual(get(chrome), 403)
        self.assertEqual(get("python-urllib/3"), 403)
        time.sleep(0.2)
        log = NGINX.log("access.log")
        self.assertIn(" tls=mismatch ", log)
        self.assertIn(" tls=other ", log)


def main():
    global ARGS, NGINX
    p = argparse.ArgumentParser()
    p.add_argument("--module", default=os.path.join(ROOT, "tmp", "build", "ngx_http_coleice_module.so"))
    p.add_argument("--nginx", default="/usr/sbin/nginx")
    ARGS, rest = p.parse_known_args()
    ARGS.module = os.path.abspath(ARGS.module)
    NGINX = Nginx()
    try:
        prog = unittest.main(argv=[sys.argv[0]] + rest, exit=False, verbosity=2)
        errors = NGINX.log("error.log")
    finally:
        NGINX.stop()
    bad = [l for l in errors.splitlines() if "[alert]" in l or "[emerg]" in l or "[crit]" in l]
    if bad:
        print("\n".join(bad), file=sys.stderr)
        sys.exit(1)
    sys.exit(0 if prog.result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
