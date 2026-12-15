/*! Coleice browser check | AGPL-3.0-or-later */
(function () {
  'use strict';

  // The same file runs as the page script and as the worker, and is
  // loaded by tests in Node. It only uses same-origin URLs and textContent,
  // so it works under strict Content-Security-Policy and Trusted Types
  // (where workers are refused, it solves on the main thread instead).

  var MAX_NONCE = 9007199254740991; // 2^53 - 1
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  var W = new Int32Array(64);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  // 64 hex characters to eight 32-bit words.
  function words(hex) {
    var p = [];
    for (var i = 0; i < 8; i++) p.push(parseInt(hex.substr(i * 8, 8), 16) | 0);
    return p;
  }

  // SHA-256 state after the first eight rounds, which depend only on the
  // 32-byte prefix and are the same for every nonce.
  function midstate(p) {
    var a = IV[0], b = IV[1], c = IV[2], d = IV[3], e = IV[4], f = IV[5], g = IV[6], h = IV[7];
    for (var i = 0; i < 8; i++) {
      var t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + p[i]) | 0;
      var t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    return [a, b, c, d, e, f, g, h];
  }

  // SHA-256(prefix || nonce as 64-bit big-endian): a single padded block.
  function digest(p, m, hi, lo, out) {
    var w = W, i, t1, t2;
    for (i = 0; i < 8; i++) w[i] = p[i];
    w[8] = hi; w[9] = lo; w[10] = 0x80000000;
    w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0; w[15] = 320;
    for (i = 16; i < 64; i++) {
      var x = w[i - 15], y = w[i - 2];
      w[i] = (w[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7] +
        (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
    }
    var a = m[0], b = m[1], c = m[2], d = m[3], e = m[4], f = m[5], g = m[6], h = m[7];
    for (i = 8; i < 64; i++) {
      t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    out[0] = (IV[0] + a) | 0; out[1] = (IV[1] + b) | 0; out[2] = (IV[2] + c) | 0; out[3] = (IV[3] + d) | 0;
    out[4] = (IV[4] + e) | 0; out[5] = (IV[5] + f) | 0; out[6] = (IV[6] + g) | 0; out[7] = (IV[7] + h) | 0;
    return out;
  }

  // Whether a hash whose first word is `w0` starts with `d` zero bits (d <= 32).
  function meets(w0, d) {
    return d === 0 || (w0 >>> (32 - d)) === 0;
  }

  // Try `count` nonces: start, start + step, ... Returns a solution or -1.
  function search(p, m, d, start, step, count, out) {
    for (var k = 0, n = start; k < count && n <= MAX_NONCE; k++, n += step) {
      digest(p, m, Math.floor(n / 4294967296) | 0, n | 0, out);
      if (meets(out[0], d)) return n;
    }
    return -1;
  }

  // SHA-256 of any byte string, for the proof-of-work prefix.
  function sha256(msg) {
    var len = msg.length, total = ((len + 9 + 63) >> 6) << 6, i, j, t1, t2;
    var buf = new Uint8Array(total), w = new Int32Array(64), h = IV.slice(), out = new Uint8Array(32);
    buf.set(msg);
    buf[len] = 0x80;
    var bits = len * 8, hi = Math.floor(bits / 4294967296), lo = bits >>> 0;
    for (i = 0; i < 4; i++) {
      buf[total - 8 + i] = (hi >>> (24 - 8 * i)) & 255;
      buf[total - 4 + i] = (lo >>> (24 - 8 * i)) & 255;
    }
    for (var off = 0; off < total; off += 64) {
      for (i = 0; i < 16; i++) {
        j = off + 4 * i;
        w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
      }
      for (i = 16; i < 64; i++) {
        var x = w[i - 15], y = w[i - 2];
        w[i] = (w[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7] +
          (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 64; i++) {
        t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    for (i = 0; i < 32; i++) out[i] = (h[i >> 2] >>> (24 - 8 * (i & 3))) & 255;
    return out;
  }

  function ascii(s) {
    var b = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 255;
    return b;
  }

  function unbase64url(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return ascii(atob(s));
  }

  // Words of SHA-256("coleice/v2/pow" || len_be64 || sealed || answer).
  function prefix(sealed, answer) {
    var label = ascii('coleice/v2/pow'), ans = ascii(answer), n = sealed.length;
    var m = new Uint8Array(label.length + 8 + n + ans.length), i;
    m.set(label);
    for (i = 0; i < 8; i++) m[label.length + i] = i < 2 ? 0 : Math.floor(n / Math.pow(2, 8 * (7 - i))) & 255;
    m.set(sealed, label.length + 8);
    m.set(ans, label.length + 8 + n);
    var d = sha256(m), p = [];
    for (i = 0; i < 8; i++) p.push((d[4 * i] << 24) | (d[4 * i + 1] << 16) | (d[4 * i + 2] << 8) | d[4 * i + 3]);
    return p;
  }

  // --- scrypt (RFC 7914) with r = 1, p = 1, for memory-hard attempts ---

  // HMAC-SHA-256 for keys of at most 64 bytes.
  function hmac(key, msg) {
    var inner = new Uint8Array(64 + msg.length), outer = new Uint8Array(96), i, k;
    for (i = 0; i < 64; i++) {
      k = i < key.length ? key[i] : 0;
      inner[i] = k ^ 0x36;
      outer[i] = k ^ 0x5c;
    }
    inner.set(msg, 64);
    outer.set(sha256(inner), 64);
    return sha256(outer);
  }

  // PBKDF2-HMAC-SHA-256 with one iteration, as scrypt uses it.
  function pbkdf2(pass, salt, len) {
    var out = new Uint8Array(len), msg = new Uint8Array(salt.length + 4);
    msg.set(salt);
    for (var i = 1, off = 0; off < len; i++, off += 32) {
      msg[salt.length + 3] = i;
      var t = hmac(pass, msg);
      out.set(t.subarray(0, Math.min(32, len - off)), off);
    }
    return out;
  }

  function salsa8(b) {
    var x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3], x4 = b[4], x5 = b[5], x6 = b[6], x7 = b[7],
      x8 = b[8], x9 = b[9], x10 = b[10], x11 = b[11], x12 = b[12], x13 = b[13], x14 = b[14], x15 = b[15], u;
    for (var i = 0; i < 8; i += 2) {
      u = x0 + x12; x4 ^= u << 7 | u >>> 25; u = x4 + x0; x8 ^= u << 9 | u >>> 23;
      u = x8 + x4; x12 ^= u << 13 | u >>> 19; u = x12 + x8; x0 ^= u << 18 | u >>> 14;
      u = x5 + x1; x9 ^= u << 7 | u >>> 25; u = x9 + x5; x13 ^= u << 9 | u >>> 23;
      u = x13 + x9; x1 ^= u << 13 | u >>> 19; u = x1 + x13; x5 ^= u << 18 | u >>> 14;
      u = x10 + x6; x14 ^= u << 7 | u >>> 25; u = x14 + x10; x2 ^= u << 9 | u >>> 23;
      u = x2 + x14; x6 ^= u << 13 | u >>> 19; u = x6 + x2; x10 ^= u << 18 | u >>> 14;
      u = x15 + x11; x3 ^= u << 7 | u >>> 25; u = x3 + x15; x7 ^= u << 9 | u >>> 23;
      u = x7 + x3; x11 ^= u << 13 | u >>> 19; u = x11 + x7; x15 ^= u << 18 | u >>> 14;
      u = x0 + x3; x1 ^= u << 7 | u >>> 25; u = x1 + x0; x2 ^= u << 9 | u >>> 23;
      u = x2 + x1; x3 ^= u << 13 | u >>> 19; u = x3 + x2; x0 ^= u << 18 | u >>> 14;
      u = x5 + x4; x6 ^= u << 7 | u >>> 25; u = x6 + x5; x7 ^= u << 9 | u >>> 23;
      u = x7 + x6; x4 ^= u << 13 | u >>> 19; u = x4 + x7; x5 ^= u << 18 | u >>> 14;
      u = x10 + x9; x11 ^= u << 7 | u >>> 25; u = x11 + x10; x8 ^= u << 9 | u >>> 23;
      u = x8 + x11; x9 ^= u << 13 | u >>> 19; u = x9 + x8; x10 ^= u << 18 | u >>> 14;
      u = x15 + x14; x12 ^= u << 7 | u >>> 25; u = x12 + x15; x13 ^= u << 9 | u >>> 23;
      u = x13 + x12; x14 ^= u << 13 | u >>> 19; u = x14 + x13; x15 ^= u << 18 | u >>> 14;
    }
    b[0] += x0; b[1] += x1; b[2] += x2; b[3] += x3; b[4] += x4; b[5] += x5; b[6] += x6; b[7] += x7;
    b[8] += x8; b[9] += x9; b[10] += x10; b[11] += x11; b[12] += x12; b[13] += x13; b[14] += x14; b[15] += x15;
  }

  // BlockMix with r = 1 on the 32 words of x, using t (16 words) as scratch.
  function blockMix(x, t) {
    var i;
    for (i = 0; i < 16; i++) t[i] = x[16 + i] ^ x[i];
    salsa8(t);
    for (i = 0; i < 16; i++) x[i] = t[i];
    for (i = 0; i < 16; i++) t[i] ^= x[16 + i];
    salsa8(t);
    for (i = 0; i < 16; i++) x[16 + i] = t[i];
  }

  // Working memory, reused across attempts: 128 * 2^cost bytes.
  function scratch(cost) {
    return { n: 1 << cost, v: new Int32Array(32 << cost), x: new Int32Array(32), t: new Int32Array(16) };
  }

  // scrypt(pass, salt, N = 2^cost, r = 1, p = 1, 32 bytes).
  function scrypt(pass, salt, mem) {
    var b = pbkdf2(pass, salt, 128), x = mem.x, v = mem.v, t = mem.t, n = mem.n, i, j, k;
    for (i = 0; i < 32; i++) x[i] = b[4 * i] | b[4 * i + 1] << 8 | b[4 * i + 2] << 16 | b[4 * i + 3] << 24;
    for (i = 0; i < n; i++) {
      v.set(x, i * 32);
      blockMix(x, t);
    }
    for (i = 0; i < n; i++) {
      j = (x[16] & (n - 1)) * 32;
      for (k = 0; k < 32; k++) x[k] ^= v[j + k];
      blockMix(x, t);
    }
    for (i = 0; i < 32; i++) {
      b[4 * i] = x[i]; b[4 * i + 1] = x[i] >>> 8; b[4 * i + 2] = x[i] >>> 16; b[4 * i + 3] = x[i] >>> 24;
    }
    return pbkdf2(pass, b, 32);
  }

  var POW_SALT = ascii('coleice/v3/pow');

  // One memory-hard attempt; returns the hash's first word.
  function hardAttempt(p, n, mem) {
    var pass = new Uint8Array(40), i, hi = Math.floor(n / 4294967296), lo = n >>> 0;
    for (i = 0; i < 8; i++) {
      pass[4 * i] = p[i] >>> 24; pass[4 * i + 1] = p[i] >>> 16; pass[4 * i + 2] = p[i] >>> 8; pass[4 * i + 3] = p[i];
    }
    for (i = 0; i < 4; i++) {
      pass[32 + i] = hi >>> (24 - 8 * i);
      pass[36 + i] = lo >>> (24 - 8 * i);
    }
    var h = scrypt(pass, POW_SALT, mem);
    return h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3];
  }

  // Like search(), for memory-hard attempts.
  function searchHard(p, d, mem, start, step, count) {
    for (var k = 0, n = start; k < count && n <= MAX_NONCE; k++, n += step) {
      if (meets(hardAttempt(p, n, mem), d)) return n;
    }
    return -1;
  }

  var core = {
    words: words, midstate: midstate, digest: digest, meets: meets, search: search,
    sha256: sha256, ascii: ascii, prefix: prefix, hmac: hmac, scrypt: scrypt, scratch: scratch,
    hardAttempt: hardAttempt, searchHard: searchHard
  };

  if (typeof module === 'object' && module.exports) {
    module.exports = core;
    return;
  }

  if (typeof document === 'undefined') {
    // Worker: search every `step`-th nonce from `start` until solved.
    self.onmessage = function (e) {
      var q = e.data, m = midstate(q.p), out = new Int32Array(8), batch = 65536, r, n;
      var mem = q.cost ? scratch(q.cost) : null;
      for (n = q.start; n <= MAX_NONCE; n += q.step * batch) {
        r = mem ? searchHard(q.p, q.d, mem, n, q.step, batch) : search(q.p, m, q.d, n, q.step, batch, out);
        if (r >= 0) return self.postMessage({ n: r });
      }
      self.postMessage({ n: -1 });
    };
    return;
  }

  var script = document.currentScript;

  // Browser probes: lay out a few boxes off-screen and report where they
  // landed. Every property that matters is set inline with !important, so
  // neither the page's stylesheets nor browser defaults can move them.
  function probe(spec) {
    var root = document.createElement('coleice-probe'), out = [];
    style(root, {
      position: 'absolute', left: '-10000px', top: '0', visibility: 'hidden', width: '2000px'
    });
    document.body.appendChild(root);

    function style(el, css) {
      var base = {
        display: 'block', margin: '0', padding: '0', border: '0 solid', 'box-sizing': 'content-box',
        float: 'none', position: 'static', 'min-width': '0', 'max-width': 'none', 'min-height': '0',
        'max-height': 'none', 'font-size': '0', 'line-height': '0', transform: 'none', zoom: '1'
      }, k;
      for (k in base) if (!(k in css)) el.style.setProperty(k, base[k], 'important');
      for (k in css) el.style.setProperty(k, css[k], 'important');
      return el;
    }

    function box(parent, css) {
      return parent.appendChild(style(document.createElement('coleice-box'), css));
    }

    function px(v) {
      return v + 'px';
    }

    try {
      var ops = spec ? spec.split(';') : [];
      for (var i = 0; i < ops.length; i++) {
        var a = ops[i].slice(2).split(',').map(Number), e, c, j;
        switch (ops[i].charAt(0)) {
          case 'b':
            e = box(root, {
              width: px(a[0]), padding: px(a[1]), 'border-width': px(a[2]),
              'box-sizing': a[3] ? 'border-box' : 'content-box'
            });
            out.push(e.offsetWidth);
            break;
          case 'f':
            c = box(root, { position: 'relative', width: px(a[0]) });
            for (j = 0; j < a[1]; j++) {
              e = box(c, { float: 'left', width: px(a[2]), height: px(a[3]), margin: px(a[4]) });
            }
            out.push(e.offsetLeft, e.offsetTop);
            break;
          case 'g':
            c = box(root, {
              position: 'relative', display: 'grid', 'grid-template-columns': 'repeat(' + a[0] + ',' + px(a[1]) + ')',
              'grid-auto-rows': px(a[2]), 'column-gap': px(a[3]), 'row-gap': px(a[3]),
              'justify-content': 'start', 'align-content': 'start'
            });
            for (j = 0; j <= a[4]; j++) e = box(c, {});
            out.push(e.offsetLeft, e.offsetTop);
            break;
          case 'c':
            e = box(root, { width: 'calc(' + px(a[0]) + ' + ' + px(a[1]) + ' * ' + a[2] + ')' });
            out.push(Math.round(parseFloat(getComputedStyle(e).width)));
            break;
          default:
            out.push('x');
        }
      }
    } catch (err) {
      out.push('x');
    }
    root.parentNode.removeChild(root);
    return out.join(',');
  }

  function run() {
    var form = document.getElementById('coleice-form');
    if (!form) return;
    var status = document.getElementById('coleice-status');
    var root = document.documentElement;
    var d = parseInt(form.getAttribute('data-difficulty'), 10) || 0;
    var cost = parseInt(form.getAttribute('data-cost'), 10) || 0;
    var p;
    var done = false, fellBack = false, workers = [];

    function say(text, state) {
      if (status && text) status.textContent = text;
      if (state) root.className += ' coleice-' + state;
    }

    function stop() {
      for (var i = 0; i < workers.length; i++) workers[i].terminate();
      workers = [];
    }

    function finish(n) {
      if (done) return;
      done = true;
      stop();
      form.elements.n.value = String(n);
      say('', 'done');
      form.submit();
    }

    function fail() {
      if (done) return;
      done = true;
      stop();
      say('Verification failed. Reload the page to try again.', 'failed');
    }

    function mainThread() {
      if (fellBack || done) return;
      fellBack = true;
      stop();
      var m = midstate(p), out = new Int32Array(8), n = 0, mem = cost ? scratch(cost) : null;
      var batch = mem ? 1 : 20000;
      (function step() {
        if (done) return;
        var r = mem ? searchHard(p, d, mem, n, 1, batch) : search(p, m, d, n, 1, batch, out);
        if (r >= 0) return finish(r);
        n += batch;
        if (n > MAX_NONCE) return fail();
        setTimeout(step, 0);
      })();
    }

    if (!navigator.cookieEnabled) {
      say('Cookies are required to continue. Enable cookies for this site, then reload the page.', 'failed');
      return;
    }

    // A challenge that keeps coming back (a clearance the site never gets to
    // see, e.g. hidden behind another site's cookie of the same name) must
    // not keep the browser solving forever.
    try {
      var key = 'coleice-solves', now = Date.now();
      var recent = JSON.parse(sessionStorage.getItem(key) || '[]');
      recent = (recent instanceof Array ? recent : []).filter(function (t) {
        return typeof t === 'number' && now - t < 60000 && t <= now;
      });
      if (recent.length >= 5) {
        say('This site keeps asking to check your browser. Make sure its cookies are not blocked, ' +
            'then reload the page in a minute.', 'failed');
        return;
      }
      recent.push(now);
      sessionStorage.setItem(key, JSON.stringify(recent));
    } catch (e) {
      // No session storage: carry on.
    }

    // The probe answer is part of what gets hashed, so it comes first.
    var answer = probe(form.getAttribute('data-probe') || '');
    form.elements.r.value = answer;
    try {
      p = prefix(unbase64url(form.elements.c.value), answer);
    } catch (e) {
      say('Verification failed. Reload the page to try again.', 'failed');
      return;
    }

    var count = Math.max(1, Math.min(navigator.hardwareConcurrency || 2, 4));
    try {
      if (!script || !script.src || typeof Worker === 'undefined') throw new Error('no worker');
      for (var i = 0; i < count; i++) {
        var w = new Worker(script.src);
        w.onmessage = function (e) {
          if (e.data && e.data.n >= 0) finish(e.data.n);
          else fail();
        };
        w.onerror = function (e) {
          if (e && e.preventDefault) e.preventDefault();
          mainThread();
        };
        w.postMessage({ p: p, d: d, cost: cost, start: i, step: count });
        workers.push(w);
      }
    } catch (e) {
      mainThread();
    }
  }

  // A page restored from the back/forward cache holds a used challenge.
  window.addEventListener('pageshow', function (e) {
    if (e.persisted) location.reload();
  });

  run();
})();
