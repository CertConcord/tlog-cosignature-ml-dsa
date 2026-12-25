// Freeze calls of collectWitnessLines for checkpoints that already have witness lines. Log
// lines and ML-DSA-44 lines are stored in earlier vectors. New signatures are ML-DSA-87
// only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { checkpoints, runCase, sha, sourcePaths } from '../reference/witness-collect-fixtures.mjs';

const at = 1700000100, skew = 30;
const vector = {
  schemaVersion: 1,
  scope: 'Collecting witness lines for a checkpoint that already has some of them',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(readFileSync(new URL(`../${path}`, import.meta.url)))])),
  at, maxFutureSkew: skew, keys: {}, lines: {}, cases: [],
};
const pairs = {};
for (const id of ['w1', 'w2', 'w3']) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role: 'witness', name: `witness.example/${id}`, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const line = (id, key, timestamp = at, checkpoint = 'next') => {
  const { name } = vector.keys[key], { origin, size, rootHex } = checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  vector.lines[id] = { key, checkpoint, timestamp, text: `\u2014 ${name} ${Buffer.concat([mlDsa87KeyID(name, pairs[key].publicKey), stamp, signature]).toString('base64')}\n` };
};
for (const id of ['w1', 'w2', 'w3']) line(id, id);
line('w1-second', 'w1', at + 10);
line('w2-second', 'w2', at + 10);
line('w1-limit', 'w1', at + skew);
line('w1-future', 'w1', at + skew + 1);
line('w1-far-future', 'w1', at + skew + 100);
line('w1-one', 'w1', at, 'one');
const [dash, name, data] = vector.lines.w1.text.trimEnd().split(' '), damaged = Buffer.from(data, 'base64');
damaged[100] ^= 1;
vector.lines['w1-damaged'] = { key: 'w1', checkpoint: 'next', timestamp: at, damaged: true, text: `${dash} ${name} ${damaged.toString('base64')}\n` };

const ok = (...lines) => ({ status: 200, lines }), conflict = size => ({ status: 409, body: `${size}\n` }), down = { status: 503 };
const log = 'log <rotation-log>', entry = (id, url = `<url:${id}>`) => `witness ${id} <${id}> ${url}`.trimEnd();
const all = (...ids) => [`group q all ${ids.join(' ')}`, 'quorum q'], any = (...ids) => [`group q any ${ids.join(' ')}`, 'quorum q'];
const two = [log, entry('w1'), entry('w2'), ...all('w1', 'w2')], either = [log, entry('w1'), entry('w2'), ...any('w1', 'w2')];
const shared = [log, entry('w1', '<url:s>'), entry('w2', '<url:s>'), ...all('w1', 'w2')];
const met = 'QUORUM_MET', unmet = 'QUORUM_NOT_MET', yes = 'ADDED', kept = 'KEPT', failed = 'ADD_CHECKPOINT_HTTP_STATUS', bad = 'TLOG_POLICY_WITNESS_SIGNATURE';
const good = { w1: [ok('w1-second')], w2: [ok('w2')] };
// `counts` has the number of requests of each server.
async function add(id, lines, item, expected, results, counts) {
  const definition = { id: 'witness-collect-keep-lines-' + id, checkpoint: 'next', lines: ['log-next', ...lines], keepLines: true, policy: two, replies: good, ...item };
  const outcome = await runCase(vector, definition);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  assert.deepEqual(outcome.witnesses?.map(({ result }) => result) ?? null, results, id);
  assert.deepEqual(Object.values(outcome.requests).map(({ length }) => length), counts, id);
  vector.cases.push({ ...definition, ...outcome });
}
const olds = { checkpoint: 'one', policy: ['log <log-old>', 'log <log-new>', entry('d44'), entry('b87'), ...all('d44', 'b87')], replies: { d44: [ok('d44')], b87: [ok('b87')] } };

await add('one-line-stays', ['w1'], {}, met, [kept, yes], [0, 1]);
await add('the-second-line-stays', ['w2'], {}, met, [yes, kept], [1, 0]);
await add('all-lines-stay', ['w1', 'w2'], {}, met, [kept, kept], [0, 0]);
await add('no-witness-line', [], {}, met, [yes, yes], [1, 1]);
await add('the-other-witness-fails', ['w1'], { replies: { ...good, w2: [down] } }, unmet, [kept, failed], [0, 1]);
await add('mldsa44-line-stays', [], { ...olds, lines: ['log-old', 'log-new', 'd44'] }, met, [kept, yes], [0, 1]);
await add('mldsa44-future-line-is-replaced', [], { ...olds, lines: ['log-old', 'log-new', 'd44-future'] }, met, [yes, yes], [1, 1]);
await add('unlisted-line-stays', ['w3', 'w1'], {}, met, [kept, yes], [0, 1]);
await add('line-without-url-stays', ['w1'], { policy: [log, entry('w1', ''), entry('w2'), ...all('w1', 'w2')], replies: { w2: [ok('w2')] } }, met, [kept, yes], [1]);
await add('the-other-request-has-a-proof', ['w1'], { replies: { ...good, w2: [conflict(1), ok('w2')] } }, met, [kept, yes], [0, 2]);

// One bad line refuses the checkpoint before any request.
await add('damaged-line', ['w1-damaged'], {}, bad, null, [0, 0]);
await add('damaged-line-beside-a-valid-one', ['w2', 'w1-damaged'], {}, bad, null, [0, 0]);
await add('line-for-another-tree', ['w1-one'], {}, bad, null, [0, 0]);
await add('two-lines-of-one-key', ['w1', 'w1-second'], {}, 'CHECKPOINT_DUPLICATE_SIGNATURE', null, [0, 0]);
const a87 = { ...olds, policy: ['log <log-old>', 'log <log-new>', entry('a87'), entry('b87'), ...any('a87', 'b87')], replies: { a87: [ok('a87')], b87: [ok('b87')] } };
await add('zero-timestamp', [], { ...a87, lines: ['log-old', 'log-new', 'a87-zero'] }, bad, null, [0, 0]);
await add('short-line', [], { ...a87, lines: ['log-old', 'log-new', 'a87-short'] }, bad, null, [0, 0]);

// A line whose time is after the limit is valid but is not counted yet.
await add('line-at-the-limit-stays', ['w1-limit'], {}, met, [kept, yes], [0, 1]);
await add('future-line-is-replaced', ['w1-future', 'w2'], {}, met, [yes, kept], [1, 0]);
await add('future-line-and-the-witness-fails', ['w1-future'], { replies: { ...good, w1: [down] } }, unmet, [failed, yes], [1, 1]);
await add('future-line-and-another-one', ['w1-future'], { replies: { ...good, w1: [ok('w1-far-future')] } }, unmet, ['ADD_CHECKPOINT_RESPONSE_TIME', yes], [1, 1]);
await add('future-line-without-url', ['w1-future'], { policy: [log, entry('w1', ''), entry('w2'), ...all('w1', 'w2')], replies: { w2: [ok('w2')] } }, unmet, ['WITNESS_NO_URL', yes], [1]);
await add('future-line-counts-later', ['w1-future'], { later: at + 60, replies: { ...good, w1: [down] } }, met, [failed, yes], [1, 1]);

// Two keys at one address.
await add('one-of-two-keys-at-one-url', ['w1'], { policy: shared, replies: { s: [ok('w1-second', 'w2')] } }, met, [kept, yes], [1]);
await add('damaged-line-of-the-other-key-in-response', ['w1'], { policy: shared, replies: { s: [ok('w1-damaged', 'w2')] } }, met, [kept, yes], [1]);
await add('both-keys-at-one-url', ['w1', 'w2'], { policy: shared, replies: { s: [ok('w1', 'w2')] } }, met, [kept, kept], [0]);

// Between two calls.
await add('the-other-witness-is-ahead', ['w1'], { replies: { ...good, w2: [conflict(9)] } }, unmet, [kept, 'WITNESS_AHEAD'], [0, 1]);
await add('the-lines-were-lost', [], { replies: { w1: [conflict(2), ok('w1-second')], w2: [conflict(2), ok('w2-second')] } }, met, [yes, yes], [2, 2]);

await add('signal-before-start', ['w1'], { abort: 'start', policy: either }, met, [kept, 'WITNESS_ABORTED'], [0, 0]);
await add('signal-during-a-request', ['w1'], { replies: { ...good, w2: [{ silent: true, abort: true }] } }, unmet, [kept, 'WITNESS_ABORTED'], [0, 1]);

// 64 signature lines.
await add('no-free-line', ['w1'], { fill: { count: 62 } }, unmet, [kept, 'WITNESS_NO_SPACE'], [0, 1]);
await add('future-line-is-replaced-without-a-free-line', ['w1-future'], { fill: { count: 62 }, policy: either }, met, [yes, 'WITNESS_NO_SPACE'], [1, 1]);

for (const [id, keepLines] of [['without-the-setting', undefined], ['setting-is-false', false]])
  await add(id, ['w1'], { keepLines }, 'WITNESS_COLLECT_LISTED_LINE', null, [0, 0]);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-collect-keep-lines.json', import.meta.url), text);
console.log('witness-collect-keep-lines vectors', vector.cases.length, sha(text), text.length);
