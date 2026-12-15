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
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
        # Metered pages from an upstream that honours Range.
        location /rb/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 2;
            proxy_pass http://127.0.0.1:{port7};
        }}
        # Metered pages produced after an internal redirect to an ungated
        # location.
        location /tf/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 3;
            try_files /nonexistent @upstream;
        }}
        location /tb/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_beacon on;
            coleice_beacon_slack 1;
            error_page 404 = @upstream;
        }}
        location @upstream {{
            proxy_pass http://127.0.0.1:{port7};
        }}
        # A metered location whose fallback is itself protected, without
        # metering of its own.
        location /gb/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 2;
            try_files /nonexistent @gated;
        }}
        location @gated {{
            coleice on;
            coleice_difficulty 4;
            proxy_pass http://127.0.0.1:{port7};
        }}
        # Metered pages from a slow upstream, fetched in parallel.
        location /slow/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 2;
            proxy_pass http://127.0.0.1:{port8};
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

    # Two servers of one site sharing the http block's secret: a strict one
    # and a lax one. Clearances from either must meet the other's policy.
    server {{
        listen 127.0.0.1:{port4};
        root {tmp}/www;
        coleice_bind_prefix 32 128;
        coleice_probes enforce;
        coleice_ttl 3s;
        coleice_verify_limit 3;
        location / {{
            coleice on;
            coleice_difficulty 4;
        }}
        location /b2/ {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 2;
            proxy_pass http://127.0.0.1:{port7};
        }}
    }}

    # Dual-stack: IPv4 clients arrive as IPv4-mapped IPv6 addresses.
    server {{
        listen [::]:{port9} ipv6only=off;
        root {tmp}/www;
        coleice_bind_prefix 32 128;
        coleice_verify_limit 3;
        location / {{
            coleice on;
            coleice_difficulty 4;
        }}
    }}

    server {{
        listen 127.0.0.1:{port5};
        root {tmp}/www;
        coleice_bind_prefix 32 128;
        coleice_ttl 24h;
        coleice_cookie_secure on;
        location / {{
            coleice on;
            coleice_difficulty 4;
        }}
        location /hard/ {{
            coleice on;
            coleice_difficulty 6;
            try_files $uri /index.html;
        }}
    }}

    # No location here has `coleice on`: the module's endpoints are not
    # served.
    server {{
        listen 127.0.0.1:{port6};
        location / {{
            return 301 https://example.org$request_uri;
        }}
    }}

    # error_page everywhere, pointing at an open location: the module's
    # refusals must not be handed on to it.
    server {{
        listen 127.0.0.1:{port10};
        root {tmp}/www;
        coleice_bind_prefix 32 128;
        error_page 400 403 404 405 413 429 = @app;
        location / {{
            coleice on;
            coleice_difficulty 4;
            coleice_budget 1;
            error_page 400 403 = @app;
            try_files $uri @app;
        }}
        location @app {{
            default_type text/html;
            return 200 "APP $request_method $uri\n";
        }}
    }}

    # Plain upstream for the proxied locations: always the same page.
    server {{
        listen 127.0.0.1:{port7};
        root {tmp}/www;
        location / {{
            try_files /budget/index.html =404;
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
        self.port4 = free_port()
        self.port5 = free_port()
        self.port6 = free_port()
        self.port7 = free_port()
        self.port10 = free_port()
        with socket.socket(socket.AF_INET6) as s6:
            s6.bind(("::", 0))
            self.port9 = s6.getsockname()[1]
        self.slow = ThreadingHTTPServer(("127.0.0.1", 0), SlowPage)
        self.port8 = self.slow.server_address[1]
        threading.Thread(target=self.slow.serve_forever, daemon=True).start()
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
                                  port3=self.port3, port4=self.port4, port5=self.port5, port6=self.port6,
                                  port7=self.port7, port8=self.port8, port9=self.port9,
                                  port10=self.port10))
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
                for port in (self.port3, self.port4, self.port5, self.port6, self.port7, self.port9,
                             self.port10):
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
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
        self.slow.shutdown()
        self.proc.terminate()
        self.proc.wait(10)
        shutil.rmtree(self.tmp, ignore_errors=True)


NGINX = None


class SlowPage(BaseHTTPRequestHandler):
    """An upstream that takes a second to answer with a page."""

    def do_GET(self):
        time.sleep(1)
        body = b"slow page\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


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


def wrong_form(html):
    """A well-formed answer to a challenge whose nonce does not solve it:
    verifying it costs the server a full proof-of-work attempt."""
    form = solve(html)
    c, rest = form.split("&n=")
    n, answer = rest.split("&r=")
    sealed = base64.urlsafe_b64decode(c[2:] + "=" * (-len(c[2:]) % 4))
    difficulty = int(attr(html, "data-difficulty"))
    prefix = hashlib.sha256(b"coleice/v2/pow" + len(sealed).to_bytes(8, "big") + sealed
                            + answer.replace("%2C", ",").encode()).digest()
    for m in range(int(n) + 1, int(n) + 100000):
        h = hashlib.sha256(prefix + m.to_bytes(8, "big")).digest()
        if int.from_bytes(h[:4], "big") >> (32 - difficulty) != 0:
            return "%s&n=%d&r=%s" % (c, m, answer)
    raise AssertionError("no wrong nonce")


def post_form(form, port, source="127.0.0.1", headers=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    h.update(headers or {})
    return request("POST", "/_coleice/verify", h, form, port=port, source=source)[0]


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

    def test_refusals_ignore_error_page(self):
        port = NGINX.port10
        for method, path, headers, body, status in (
                ("POST", "/", {}, "a=1", 403),
                ("GET", "/_coleice/nope", {}, None, 404),
                ("POST", "/_coleice/nope", {}, "a=1", 405),
                ("GET", "/_coleice/verify", {}, None, 405),
                ("POST", "/_coleice/verify", {}, "junk", 403),
                ("POST", "/_coleice/verify", {"Origin": "https://evil.example"}, "c=x&n=1&r=1", 403),
                ("POST", "/_coleice/verify", {}, "c=x&n=1&r=" + "1" * 5000, 413)):
            r, got = request(method, path, headers, body=body, port=port)
            self.assertEqual(r.status, status, (method, path))
            self.assertNotIn(b"APP", got, (method, path))
        cookie = cookie_of(clear("/x", port=port))
        r, got = request("GET", "/x", {"Cookie": cookie}, port=port)
        self.assertEqual((r.status, got), (200, b"APP GET /x\n"))
        r, got = request("GET", "/x", {"Cookie": cookie}, port=port)
        self.assertEqual(r.status, 403)  # Spent, and not served from @app.
        self.assertNotIn(b"APP", got)
        # A malformed body turns the refusal into a 400: still not handed on.
        for method in ("GET", "POST"):
            with socket.create_connection(("127.0.0.1", port), 10) as s:
                s.sendall(f"{method} /secret?q=1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {UA}\r\n"
                          "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\n".encode())
                got = b""
                while chunk := s.recv(65536):
                    got += chunk
            self.assertTrue(got.startswith(b"HTTP/1.1 400"), (method, got[:80]))
            self.assertNotIn(b"APP", got, method)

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

        # Copies of one clearance in one beacon fetch credit it once.
        def pages(copies):
            cookie = cookie_of(clear("/beacon/"))
            link = None
            for _ in range(2):
                r, _ = request("GET", "/beacon/", {"Cookie": cookie})
                link = r.getheader("Link")
            request("GET", link[1:link.index(">")], {"Cookie": "; ".join([cookie] * copies)})
            return [request("GET", "/beacon/", {"Cookie": cookie})[0].status for _ in range(4)]
        self.assertEqual(pages(3), pages(1))

    def test_policy_of_the_accepting_server(self):
        strict, lax = NGINX.port4, NGINX.port5
        # Wrong probe answer: refused by the strict server, issued by the lax
        # one, and the strict server must not take the lax one's cookie.
        r, body = request("GET", "/", port=strict)
        form = solve(body.decode(), "0,0,0,0,0,0")
        post = lambda port: request("POST", "/_coleice/verify",
                                    {"Content-Type": "application/x-www-form-urlencoded"}, form, port=port)[0]
        self.assertEqual(post(strict).status, 403)
        r = post(lax)
        self.assertEqual(r.status, 303)
        name_value = cookie_of(r)
        self.assertEqual(request("GET", "/", {"Cookie": name_value}, port=lax)[0].status, 200)
        r, _ = request("GET", "/", {"Cookie": name_value}, port=strict)
        self.assertEqual((r.status, r.getheader("Coleice-Mitigated")), (403, "challenge"))
        # Right answer, issued by the lax server for 24h: the strict server
        # takes it only for its own 3s.
        r, body = request("GET", "/", port=strict)
        form = solve(body.decode())
        r = post(lax)
        self.assertEqual(r.status, 303)
        self.assertIn("; Secure", r.getheader("Set-Cookie"))
        cookie = cookie_of(r)
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=strict)[0].status, 200)
        time.sleep(3.5)
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=strict)[0].status, 403)
        self.assertEqual(request("GET", "/", {"Cookie": cookie}, port=lax)[0].status, 200)

    def test_difficulty_and_memory_of_the_accepting_location(self):
        lax = NGINX.port5
        easy = cookie_of(clear("/", port=lax))
        self.assertEqual(request("GET", "/", {"Cookie": easy}, port=lax)[0].status, 200)
        r, body = request("GET", "/hard/", {"Cookie": easy}, port=lax)
        self.assertEqual(r.status, 403)
        self.assertIn('data-difficulty="6"', body.decode())
        hard = cookie_of(clear("/hard/", port=lax))
        self.assertEqual(request("GET", "/hard/", {"Cookie": hard}, port=lax)[0].status, 200)
        self.assertEqual(request("GET", "/", {"Cookie": hard}, port=lax)[0].status, 200)
        # Earned with plain SHA-256 attempts: not enough where scrypt is asked.
        self.assertEqual(request("GET", "/mem/", {"Cookie": cookie_of(clear())})[0].status, 403)

    def test_endpoints_only_where_something_is_protected(self):
        r, _ = request("POST", "/_coleice/verify", body="c=x&n=1&r=1", port=NGINX.port6)
        self.assertEqual(r.status, 301)
        self.assertEqual(request("GET", "/_coleice/b/00000000.css", port=NGINX.port6)[0].status, 301)

    def test_verify_limit(self):
        # Per client address: each test uses addresses no other test uses.
        port = NGINX.port4
        # Every attempt that costs the server a proof-of-work counts, wrong
        # or right; then 429 before any more work.
        html = request("GET", "/", port=port, source="127.0.0.3")[1].decode()
        bad = wrong_form(html)
        self.assertEqual([post_form(bad, port, "127.0.0.3").status for _ in range(3)], [403, 403, 403])
        r = post_form(bad, port, "127.0.0.3")
        self.assertEqual((r.status, r.getheader("Retry-After")), (429, "60"))
        # A right solution is free the first time; posting it again and
        # again is limited too.
        good = solve(request("GET", "/", port=port, source="127.0.0.5")[1].decode())
        self.assertEqual([post_form(good, port, "127.0.0.5").status for _ in range(5)], [303, 303, 303, 303, 429])
        # Fresh solutions are always free.
        for _ in range(5):
            self.assertEqual(clear("/", port=port, source="127.0.0.17").status, 303)
        # Posts that fail a cheap check cost nothing and are not counted.
        statuses = [post_form("c=x&n=1&r=1", port, "127.0.0.4").status for _ in range(6)]
        self.assertEqual(statuses, [403] * 6)
        good = solve(request("GET", "/", port=port, source="127.0.0.4")[1].decode())
        self.assertEqual(post_form(good, port, "127.0.0.4").status, 303)
        time.sleep(0.2)
        self.assertIn('"POST /_coleice/verify HTTP/1.1" 429 limited ', NGINX.log("access.log"))

    def test_verify_limit_holds_for_parallel_requests(self):
        # Bodies that arrive together, after their headers passed the early
        # check, still get at most `limit` attempts.
        port = NGINX.port4
        html = request("GET", "/", port=port, source="127.0.0.8")[1].decode()
        body = wrong_form(html).encode()
        socks = []
        for _ in range(6):
            s = socket.create_connection(("127.0.0.1", port), 5, source_address=("127.0.0.8", 0))
            s.sendall(("POST /_coleice/verify HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUser-Agent: %s\r\n"
                       "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n"
                       "Connection: close\r\n\r\n" % (port, UA, len(body))).encode())
            socks.append(s)
        time.sleep(0.5)
        for s in socks:
            s.sendall(body)
        statuses = []
        for s in socks:
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            statuses.append(int(data.split(b" ", 2)[1]))
        self.assertEqual(sorted(statuses), [403, 403, 403, 429, 429, 429])

    def test_verify_limit_on_dual_stack(self):
        # IPv4 clients on an IPv6 socket are counted per IPv4 address.
        port = NGINX.port9
        html = request("GET", "/", port=port, source="127.0.0.12")[1].decode()
        bad = wrong_form(html)
        self.assertEqual([post_form(bad, port, "127.0.0.12").status for _ in range(4)], [403, 403, 403, 429])
        good = solve(request("GET", "/", port=port, source="127.0.0.13")[1].decode())
        self.assertEqual(post_form(good, port, "127.0.0.13").status, 303)

    def test_cross_origin_verify(self):
        # A page elsewhere cannot make a visitor's browser post here, and
        # such posts do not count against the visitor's address.
        port = NGINX.port4
        html = request("GET", "/", port=port, source="127.0.0.14")[1].decode()
        bad = wrong_form(html)
        for h in ({"Origin": "http://evil.example"}, {"Origin": "null"},
                  {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                  {"Origin": "http://127.0.0.1:%d.evil.example" % port}):
            for _ in range(4):
                self.assertEqual(post_form(bad, port, "127.0.0.14", h).status, 403, h)
        good = solve(html)
        same = {"Origin": "http://127.0.0.1:%d" % port}
        self.assertEqual(post_form(good, port, "127.0.0.14", same).status, 303)
        self.assertEqual(post_form(good, port, "127.0.0.14", {"Sec-Fetch-Site": "same-origin"}).status, 303)
        time.sleep(0.2)
        self.assertIn("cross-origin post", NGINX.log("error.log"))

    def test_chunked_verify_body(self):
        form = solve(request("GET", "/x")[1].decode()).encode()
        r, _ = request("POST", "/_coleice/verify", {"Transfer-Encoding": "chunked",
                                                    "Content-Type": "application/x-www-form-urlencoded"},
                       body=b"%x\r\n%s\r\n0\r\n\r\n" % (len(form), form))
        self.assertEqual(r.status, 303)

    def test_shadowed_cookie(self):
        # Another host of the same site may set a cookie of the same name
        # that the browser sends first: the real clearance still counts.
        cookie = cookie_of(clear())
        name = "coleice_clearance"
        variants = ["".join(c.upper() if (i >> k) & 1 else c for k, c in enumerate(name)) for i in range(1, 41)]
        for header in ("coleice_clearance=x; " + cookie, cookie + "; coleice_clearance=x",
                       "coleice_clearance=" + "A" * 134 + "; " + cookie,
                       "; ".join(v + "=" + "A" * 134 for v in variants) + "; " + cookie,
                       "; ".join(name + "=" + "B" * 134 for _ in range(40)) + "; " + cookie):
            self.assertEqual(request("GET", "/", {"Cookie": header})[0].status, 200, header[:60])
        # The name is case-sensitive, as in browsers.
        self.assertEqual(request("GET", "/", {"Cookie": cookie.replace(name, name.upper())})[0].status, 403)

    def test_range_requests_are_metered(self):
        for rng in ("bytes=0-", "bytes=0-0,1-"):
            cookie = cookie_of(clear("/rb/"))
            statuses = [request("GET", "/rb/", {"Cookie": cookie, "Range": rng})[0].status for _ in range(4)]
            self.assertEqual(statuses, [206, 206, 403, 403], rng)

    def test_metering_after_internal_redirect(self):
        cookie = cookie_of(clear("/tf/"))
        statuses = [request("GET", "/tf/", {"Cookie": cookie})[0].status for _ in range(5)]
        self.assertEqual(statuses, [200, 200, 200, 403, 403])
        time.sleep(0.2)
        self.assertRegex(NGINX.log("access.log"), r'"GET /tf/ HTTP/1.1" 200 pass probe=ok tls=none id=[0-9a-f]{32}\n')
        # error_page to a named location, with the beacon.
        cookie = cookie_of(clear("/tb/"))
        r, _ = request("GET", "/tb/", {"Cookie": cookie})
        self.assertEqual(r.status, 200)
        self.assertRegex(r.getheader("Link") or "", r"^</_coleice/b/[0-9a-f]{8}\.css>")
        statuses = [request("GET", "/tb/", {"Cookie": cookie})[0].status for _ in range(3)]
        self.assertEqual(statuses, [200, 403, 403])

    def test_metering_after_redirect_into_another_gated_location(self):
        cookie = cookie_of(clear("/gb/"))
        statuses = [request("GET", "/gb/", {"Cookie": cookie})[0].status for _ in range(4)]
        self.assertEqual(statuses, [200, 200, 403, 403])

    def test_reposted_solution_never_buys_a_fresh_budget(self):
        # The strict server's clearances last 3 s; a solution posted again
        # within the challenge's lifetime gives a later one with the same id.
        port = NGINX.port4
        html = request("GET", "/b2/", port=port, source="127.0.0.15")[1].decode()
        form = solve(html)
        c1 = cookie_of(post_form(form, port, "127.0.0.15"))
        get = lambda c: request("GET", "/b2/", {"Cookie": c}, port=port, source="127.0.0.15")[0].status
        self.assertEqual([get(c1) for _ in range(3)], [200, 200, 403])
        time.sleep(1.2)
        c2 = cookie_of(post_form(form, port, "127.0.0.15"))
        self.assertEqual(get(c2), 403)
        # Past the first clearance's expiry, with ledger traffic meanwhile.
        time.sleep(2.5)
        other = cookie_of(clear("/b2/", port=port, source="127.0.0.16"))
        self.assertEqual(request("GET", "/b2/", {"Cookie": other}, port=port, source="127.0.0.16")[0].status, 200)
        self.assertEqual(get(c2), 403)

    def test_parallel_requests_stay_within_budget(self):
        cookie = cookie_of(clear("/slow/"))
        results = []
        barrier = threading.Barrier(8)

        def get():
            barrier.wait()
            results.append(request("GET", "/slow/", {"Cookie": cookie})[0].status)

        threads = [threading.Thread(target=get) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), [200, 200] + [403] * 6)
        self.assertEqual(request("GET", "/slow/", {"Cookie": cookie})[0].status, 403)
        # The server is fine afterwards.
        self.assertEqual(request("GET", "/open/")[0].status, 200)

    def test_reputation_file_replaced_by_a_fifo(self):
        NGINX.reputation("127.0.0.0/8", "drop", "64502")
        time.sleep(2.5)
        self.assertEqual(request("GET", "/rep")[1], b"64502|drop|80")
        fifo = os.path.join(NGINX.tmp, "fifo")
        os.mkfifo(fifo)
        os.rename(fifo, os.path.join(NGINX.tmp, "rep.db"))
        time.sleep(2.5)
        started = time.time()
        for _ in range(4):
            self.assertEqual(request("GET", "/rep")[1], b"64502|drop|80")
        self.assertLess(time.time() - started, 2)
        self.assertIn("is not a regular file", NGINX.log("error.log"))

    def test_reputation_stale_warning(self):
        # A valid, empty database compiled in 1970.
        db = os.path.join(NGINX.tmp, "old.db")
        with open(db, "wb") as f:
            f.write(b"COLEREP1" + (1).to_bytes(8, "little") + bytes(8))
        os.rename(db, os.path.join(NGINX.tmp, "rep.db"))
        time.sleep(2.5)
        self.assertRegex(NGINX.log("error.log"), r"reputation database .* holds feed data from \d+ days ago")

    def test_secure_cookie_name_needs_secure(self):
        conf = os.path.join(NGINX.tmp, "bad.conf")
        with open(conf, "w") as f:
            f.write("load_module %s;\nevents {}\nhttp { coleice_secret_file %s/secret;\n"
                    "coleice_cookie_name __Host-c; server { listen 127.0.0.1:1; } }\n"
                    % (ARGS.module, NGINX.tmp))
        test = subprocess.run([ARGS.nginx, "-t", "-p", NGINX.tmp, "-c", conf], capture_output=True, text=True)
        self.assertNotEqual(test.returncode, 0)
        self.assertIn('requires "coleice_cookie_secure on"', test.stderr)

    def test_secure_cookie_prefix_any_case(self):
        conf = os.path.join(NGINX.tmp, "bad.conf")
        with open(conf, "w") as f:
            f.write("load_module %s;\npid bad.pid;\nevents {}\nhttp { coleice_secret_file %s/secret;\n"
                    "coleice_cookie_name __host-c; server { listen 127.0.0.1:1; } }\n"
                    % (ARGS.module, NGINX.tmp))
        test = subprocess.run([ARGS.nginx, "-t", "-p", NGINX.tmp, "-c", conf], capture_output=True, text=True)
        self.assertNotEqual(test.returncode, 0)
        self.assertIn('requires "coleice_cookie_secure on"', test.stderr)

    def test_memory_cost_limit(self):
        conf = os.path.join(NGINX.tmp, "bad.conf")
        with open(conf, "w") as f:
            f.write("load_module %s;\nevents {}\nhttp { coleice_secret_file %s/secret; coleice_memory 8m; }\n"
                    % (ARGS.module, NGINX.tmp))
        test = subprocess.run([ARGS.nginx, "-t", "-p", NGINX.tmp, "-c", conf], capture_output=True, text=True)
        self.assertNotEqual(test.returncode, 0)
        self.assertIn("between 128k and 4m", test.stderr)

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
