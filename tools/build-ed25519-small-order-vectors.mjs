// Freeze the parameters and results for Ed25519 points of small order. No signature is written.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { admissions, at, challenge, encodeTorsion, entryNames, origin, runEntry, runSteps, signature, signedBody } from '../reference/ed25519-small-order-fixtures.mjs';

const p = 2n ** 255n - 19n, first = 'small-order first log key', nonce = 'small-order nonce';
const encode = (y, sign) => Buffer.from((y | BigInt(sign) << 255n).toString(16).padStart(64, '0'), 'hex').reverse().toString('hex');
// The eight points as they are encoded, and the six other encodings of four of them.
const canonical = Array.from({ length: 8 }, (_, torsion) => ({ id: `point-${torsion}`, torsion, hex: encodeTorsion(torsion).toString('hex') }));
const zeroY = sign => canonical.findIndex(({ hex }) => hex === encode(0n, sign));
const encodings = [...canonical,
  { id: 'y-1-with-sign', torsion: 0, hex: encode(1n, 1) }, { id: 'y-p-minus-1-with-sign', torsion: 4, hex: encode(p - 1n, 1) },
  { id: 'y-p', torsion: zeroY(0), hex: encode(p, 0) }, { id: 'y-p-with-sign', torsion: zeroY(1), hex: encode(p, 1) },
  { id: 'y-p-plus-1', torsion: 0, hex: encode(p + 1n, 0) }, { id: 'y-p-plus-1-with-sign', torsion: 0, hex: encode(p + 1n, 1) },
];

// The equation without the factor 8 holds if R + k * key has no part of small order.
const rest = (key, R, n, own = R.torsion) => Number((BigInt(own) + challenge(key, R, signedBody(n)) * BigInt(key.torsion)) % 8n);
const find = condition => { for (let n = 0; ; n++) if (condition(n)) return n; };
const cases = [], push = (id, item) => cases.push({ id: `ed25519-small-order-${id}`, ...item });

for (const { id, hex } of encodings) push(`key-${id}`, { expected: 'REFUSED', key: { hex }, n: 0 });
for (let torsion = 0; torsion < 8; torsion++) {
  const key = { label: first, torsion };
  push(torsion ? `key-of-mixed-order-${torsion}` : 'key-of-prime-order', { expected: 'ADMITTED', key, n: find(n => rest(key, { label: nonce, torsion: 0 }, n) === 0) });
}
const mixed = { label: first, torsion: 1 }, prime = { label: first, torsion: 0 };
for (const { id, torsion, hex } of encodings) push(`r-${id}`, { expected: 'INVALID', key: mixed, R: { hex }, n: find(n => rest(mixed, { hex }, n, torsion) === 0) });
for (let torsion = 1; torsion < 8; torsion++) {
  const R = { label: nonce, torsion };
  push(`r-of-mixed-order-${torsion}`, { expected: 'VERIFIED', key: mixed, R, n: find(n => rest(mixed, R, n) === 0) });
}
const R = { label: nonce, torsion: 1 };
push('only-the-equation-with-factor-8', { expected: 'INVALID', key: mixed, R, n: find(n => rest(mixed, R, n) !== 0) });
push('ordinary-signature', { expected: 'VERIFIED', key: prime, R: { label: nonce, torsion: 0 }, n: 0 });
push('ordinary-signature-with-changed-bit', { expected: 'INVALID', key: prime, R: { label: nonce, torsion: 0 }, n: 0, changed: true });
for (const item of cases) {
  if (item.R) {
    const result = await signature(item), good = item.expected === 'VERIFIED';
    assert.deepEqual(result, { logSignatureStatus: good ? 'verified' : 'invalid', compareCheckpoints: good ? 'SAME' : 'CHECKPOINT_FOLLOW_LOG_SIGNATURE' }, item.id);
    item.outcome = result;
  } else {
    item.outcome = await admissions(item.key, item.n);
    assert.equal(item.outcome.parseVerifierKey, item.expected === 'ADMITTED' ? 'ed25519' : 'VERIFIER_KEY', item.id);
  }
}
const name = text => text.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`);
for (const entry of entryNames) for (const lines of [['good'], ['smallR'], ['changedBit'], ['smallR', 'good'], ['changedBit', 'good']]) {
  const suffix = `${name(entry)}-${lines.map(name).join('-and-')}`;
  const result = String(await runEntry({ id: 'ed25519-small-order-' + suffix, entry, lines }));
  push(suffix, { expected: result, entry, lines });
}
for (const [id, item] of [
  ...['smallR', 'changedBit', 'changedMlDsaBit'].map(fault => [`repair-${name(fault)}`, { repair: 'log', fault }]),
  ['repair-with-extension-line-by-ml-dsa', { repair: 'extension', fault: 'smallR', repaired: ['mlDsa'] }],
  ['repair-with-extension-line-by-removal', { repair: 'extension', fault: 'smallR', repaired: ['good'] }],
  ['repair-witness-line-quorum-stays', { repair: 'witness', quorum: 'either' }],
  ['repair-witness-line-quorum-lost', { repair: 'witness', quorum: 'w' }],
  ['stored-text-that-cannot-be-read', { repair: 'unreadable' }],
  ['append-without-publication', { repair: 'append', publish: true }],
  ['append-without-publish-callback', { repair: 'append', publish: false }],
]) {
  const outcome = await runSteps({ ...item, id: 'ed25519-small-order-' + id });
  push(id, { expected: outcome.at(-1)[1], ...item, outcome });
}
const vector = { schemaVersion: 1, scope: 'Ed25519 log keys and signatures with points of small order, and the repair of a stored checkpoint',
  origin, at, cases };
writeFileSync(new URL('../vectors/ed25519-small-order.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
console.log(cases.length, 'cases');
