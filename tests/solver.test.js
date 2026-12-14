// SPDX-License-Identifier: AGPL-3.0-or-later
// Checks the browser solver against Node's SHA-256 and the Rust test vector.
// Run: node tests/solver.test.js
'use strict';

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const s = require(path.join(__dirname, '..', 'core', 'assets', 'solver.js'));

function hex(words) {
  return Array.from(words, (w) => (w >>> 0).toString(16).padStart(8, '0')).join('');
}

// Random prefixes and nonces, including ones above 2^32.
for (let i = 0; i < 2000; i++) {
  const prefix = crypto.randomBytes(32);
  const n = i < 1000 ? crypto.randomInt(0, 2 ** 32) : crypto.randomInt(0, 2 ** 47) * 32 + (i % 32);
  const msg = Buffer.alloc(40);
  prefix.copy(msg);
  msg.writeBigUInt64BE(BigInt(n), 32);
  const want = crypto.createHash('sha256').update(msg).digest('hex');
  const p = s.words(prefix.toString('hex'));
  const got = s.digest(p, s.midstate(p), Math.floor(n / 2 ** 32) | 0, n | 0, new Int32Array(8));
  assert.strictEqual(hex(got), want, `nonce ${n}`);
}

// General SHA-256 against Node's, across block boundaries.
for (let len = 0; len < 300; len++) {
  const m = crypto.randomBytes(len);
  assert.strictEqual(Buffer.from(s.sha256(new Uint8Array(m))).toString('hex'),
    crypto.createHash('sha256').update(m).digest('hex'), `length ${len}`);
}

// Shared with core/src/pow.rs (known_vector): the prefix covers the sealed
// challenge and the probe answer.
const p = s.prefix(s.ascii('coleice test vector'), '1,2,3');
assert.strictEqual(hex(p), 'a556a3996ae1f44dbd7cff1647bd0fbdfb754fa061b0f2dbcbdbdfc11fd10467');
assert.strictEqual(s.search(p, s.midstate(p), 12, 0, 1, 1e6, new Int32Array(8)), 6361);

// Strided search, as the workers do it, finds the same first solution.
const found = [0, 1, 2, 3].map((start) => s.search(p, s.midstate(p), 12, start, 4, 1e6, new Int32Array(8)));
assert.strictEqual(Math.min(...found.filter((n) => n >= 0)), 6361);

// Memory-hard attempts are standard scrypt (RFC 7914), as Node computes it.
for (let i = 0; i < 20; i++) {
  const prefix = crypto.randomBytes(32);
  const n = crypto.randomInt(0, 2 ** 40);
  const pass = Buffer.alloc(40);
  prefix.copy(pass);
  pass.writeBigUInt64BE(BigInt(n), 32);
  const want = crypto.scryptSync(pass, 'coleice/v3/pow', 32, { N: 1024, r: 1, p: 1 });
  const got = s.hardAttempt(s.words(prefix.toString('hex')), n, s.scratch(10));
  assert.strictEqual(got >>> 0, want.readUInt32BE(0), `nonce ${n}`);
}
// Shared with core/src/pow.rs (attempt_is_scrypt).
const full = s.scrypt(new Uint8Array(Buffer.concat([Buffer.alloc(32), Buffer.from([0, 0, 0, 0, 0, 0, 0, 7])])),
  s.ascii('coleice/v3/pow'), s.scratch(10));
assert.strictEqual(Buffer.from(full).toString('hex'),
  '98762263a25fdbfbe260cedbb24129107815fb6e4101c1b3e2f6e8e974f0ee48');

// Rough speed, for choosing defaults.
if (process.env.BENCH) {
  for (const cost of [12, 13, 14, 15]) {
    const mem = s.scratch(cost), q = s.words('00'.repeat(32));
    const t = process.hrtime.bigint();
    for (let n = 0; n < 20; n++) s.hardAttempt(q, n, mem);
    console.log(`cost ${cost} (${128 << cost >> 10} KiB): ${(Number(process.hrtime.bigint() - t) / 20e6).toFixed(2)} ms/attempt`);
  }
}

assert.ok(s.meets(0, 32));
assert.ok(!s.meets(1, 32));
assert.ok(s.meets(0x0fffffff, 4));
assert.ok(!s.meets(0x10000000, 4));
assert.ok(s.meets(-1, 0));

console.log('solver.test.js: ok');
