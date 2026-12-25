// Freeze calls of collectWitnessLines against scripted loopback witnesses. Log lines and
// the ML-DSA-44 lines are stored in earlier vectors. New signatures are ML-DSA-87 only,
// and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { buildNote, checkpoints, runCase, sha, sourcePaths } from '../reference/witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const at = 1700000100;
const vector = {
  schemaVersion: 1,
  scope: 'Collecting witness lines for one checkpoint under a tlog-policy file',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(read(path))])),
  at, maxFutureSkew: 30, keys: {}, lines: {}, cases: [],
};
const pairs = {};
for (const id of ['w1', 'w2', 'w3']) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role: 'witness', name: `witness.example/${id}`, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const line = (id, key, timestamp = at) => {
  const { name } = vector.keys[key], { origin, size, rootHex } = checkpoints.next, stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  vector.lines[id] = { key, checkpoint: 'next', timestamp, text: `\u2014 ${name} ${Buffer.concat([mlDsa87KeyID(name, pairs[key].publicKey), stamp, signature]).toString('base64')}\n` };
};
for (const id of ['w1', 'w2', 'w3']) line(id, id);
line('w2-later', 'w2', at + 60);
const [dash, name, data] = vector.lines.w2.text.trimEnd().split(' '), damaged = Buffer.from(data, 'base64');
damaged[100] ^= 1;
vector.lines['w2-damaged'] = { key: 'w2', checkpoint: 'next', timestamp: at, damaged: true, text: `${dash} ${name} ${damaged.toString('base64')}\n` };

const add = async (id, item, expected, results, extra = {}) => {
  const definition = { id: 'witness-collect-' + id, checkpoint: 'next', lines: ['log-next'], ...item };
  const outcome = await runCase(vector, definition);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  if (results) assert.deepEqual(outcome.witnesses.map(({ result }) => result), results, id);
  for (const [server, count] of Object.entries(extra.requests ?? {})) assert.equal(outcome.requests[server].length, count, id);
  if (extra.tileReads !== undefined) assert.equal(outcome.tileReads.length, extra.tileReads, id);
  vector.cases.push({ ...definition, ...outcome });
  return outcome;
};
const log = 'log <rotation-log>', met = 'QUORUM_MET', unmet = 'QUORUM_NOT_MET', yes = 'ADDED';
const ok = (...lines) => ({ status: 200, lines }), conflict = size => ({ status: 409, body: `${size}\n` });
const entry = (id, url = `<url:${id}>`) => `witness ${id} <${id}> ${url}`.trimEnd();
const all = (...ids) => [`group q all ${ids.join(' ')}`, 'quorum q'], any = (...ids) => [`group q any ${ids.join(' ')}`, 'quorum q'];
const two = [log, entry('w1'), entry('w2'), ...all('w1', 'w2')], either = [log, entry('w1'), entry('w2'), ...any('w1', 'w2')];
const good = { w1: [ok('w1')], w2: [ok('w2')] };

await add('two-witnesses', { policy: two, replies: good }, met, [yes, yes], { requests: { w1: 1, w2: 1 } });
const olds = ['log <log-old>', 'log <log-new>'], one = { checkpoint: 'one', lines: ['log-old', 'log-new'] };
await add('mldsa44-and-mldsa87-witness', { ...one, policy: [...olds, entry('d44', '<url:d44>'), entry('b87', '<url:b87>'), ...all('d44', 'b87')], replies: { d44: [ok('d44')], b87: [ok('b87')] } }, met, [yes, yes]);
const shared = { ...one, policy: [...olds, 'witness old <witness-old> <url:s>', 'witness new <witness-new> <url:s>', ...all('old', 'new')] };
await add('two-keys-of-one-witness', { ...shared, replies: { s: [ok('witness-new', 'witness-old')] } }, met, [yes, yes], { requests: { s: 1 } });
const named = [log, entry('w1', '<url:s>'), entry('w2', '<url:s>'), ...all('w1', 'w2')];
await add('two-names-at-one-url', { policy: named, replies: { s: [ok('w1', 'w2')] } }, met, [yes, yes], { requests: { s: 1 } });
await add('two-spellings-of-one-url', { policy: [log, entry('w1', '<url:s>/w'), entry('w2', '<url:s>/w/'), ...all('w1', 'w2')], replies: { s: [ok('w1', 'w2')] } }, met, [yes, yes], { requests: { s: 1 } });
await add('damaged-line-beside-valid-line', { policy: [log, entry('w1', '<url:s>'), entry('w2', '<url:s>'), ...any('w1', 'w2')], replies: { s: [ok('w2-damaged', 'w1')] } }, met, [yes, 'ADD_CHECKPOINT_SIGNATURE']);
await add('unlisted-line-in-response', { policy: two, replies: { w1: [ok('w3', 'w1')], w2: [ok('w2')] } }, met, [yes, yes]);
await add('unlisted-line-in-checkpoint', { lines: ['w3', 'log-next'], policy: two, replies: good }, met, [yes, yes]);
// The old key of the witness has the listed name and an unlisted key ID.
await add('old-key-line-in-checkpoint', { checkpoint: 'one', lines: ['log-old', 'log-new', 'witness-old'], policy: [...olds, 'witness new <witness-new> <url:s>', 'quorum new'], replies: { s: [ok('witness-new')] } }, met, [yes], { requests: { s: 1 } });
const first = await add('first-witness-answers-first', { policy: two, replies: { w1: [ok('w1')], w2: [{ ...ok('w2'), after: 'w1' }] } }, met, [yes, yes]);
const second = await add('second-witness-answers-first', { policy: two, replies: { w1: [{ ...ok('w1'), after: 'w2' }], w2: [ok('w2')] } }, met, [yes, yes]);
assert.equal(first.noteSha256, second.noteSha256);

// Recorded sizes.
await add('recorded-size-one', { policy: two, replies: { ...good, w2: [conflict(1), ok('w2')] } }, met, [yes, yes], { requests: { w1: 1, w2: 2 }, tileReads: 1 });
await add('two-witnesses-need-one-tile', { policy: two, replies: { w1: [conflict(1), ok('w1')], w2: [conflict(1), ok('w2')] } }, met, [yes, yes], { tileReads: 1 });
await add('recorded-size-equals-checkpoint', { policy: two, replies: { ...good, w2: [conflict(2), ok('w2')] } }, met, [yes, yes], { requests: { w2: 2 }, tileReads: 0 });
await add('recorded-size-zero', { policy: either, replies: { ...good, w2: [conflict(0)] } }, met, [yes, 'WITNESS_SIZE_ZERO'], { requests: { w2: 1 } });
await add('recorded-size-ahead', { policy: either, replies: { ...good, w2: [conflict(9)] } }, met, [yes, 'WITNESS_AHEAD'], { requests: { w2: 1 }, tileReads: 0 });
await add('second-conflict', { policy: either, attempts: 2, replies: { ...good, w2: [conflict(1), conflict(2)] } }, met, [yes, 'WITNESS_CONFLICT'], { requests: { w2: 2 } });
await add('conflict-with-other-content-type', { policy: either, replies: { ...good, w2: [{ ...conflict(1), type: 'text/plain' }] } }, met, [yes, 'ADD_CHECKPOINT_CONFLICT_BODY']);
await add('tile-read-fails', { policy: either, tile: 'fails', replies: { ...good, w2: [conflict(1)] } }, met, [yes, 'WITNESS_TILE'], { requests: { w2: 1 }, tileReads: 1 });
await add('tile-of-another-tree', { policy: either, tile: 'other', replies: { ...good, w2: [conflict(1)] } }, met, [yes, 'TLOG_TILES_ROOT'], { requests: { w2: 1 } });

// Time.
await add('witness-signs-after-the-clock-advanced', { policy: two, later: at + 60, replies: { ...good, w2: [ok('w2-later')] } }, met, [yes, yes]);
await add('witness-signs-in-the-future', { policy: either, replies: { ...good, w2: [ok('w2-later')] } }, met, [yes, 'ADD_CHECKPOINT_RESPONSE_TIME']);
await add('zero-timestamp', { ...one, policy: [...olds, entry('a87'), entry('b87'), ...any('a87', 'b87')], replies: { a87: [ok('a87-zero')], b87: [ok('b87')] } }, met, ['CHECKPOINT_TIMESTAMP_ZERO', yes]);

// A witness that fails does not stop the others.
await add('http-error', { policy: either, replies: { ...good, w2: [{ status: 503 }] } }, met, [yes, 'ADD_CHECKPOINT_HTTP_STATUS']);
await add('redirect', { policy: either, replies: { ...good, w2: [{ status: 307, location: 'target' }], target: [ok('w2')] } }, met, [yes, 'ADD_CHECKPOINT_HTTP_STATUS'], { requests: { target: 0 } });
await add('connection-closed', { policy: either, replies: { ...good, w2: [{ close: true }] } }, met, [yes, 'WITNESS_NETWORK']);
await add('response-over-65536-bytes', { policy: either, replies: { ...good, w2: [{ status: 200, length: 65537 }] } }, met, [yes, 'ADD_CHECKPOINT_HTTP_BODY_LIMIT']);
await add('response-without-listed-line', { policy: either, replies: { ...good, w2: [ok('w3')] } }, met, [yes, 'ADD_CHECKPOINT_RESPONSE']);
await add('witness-without-url', { policy: [log, entry('w1'), entry('w2', ''), ...any('w1', 'w2')], replies: { w1: [ok('w1')] } }, met, [yes, 'WITNESS_NO_URL']);
await add('url-with-other-scheme', { policy: [log, entry('w1'), entry('w2', 'ftp://witness.example/'), ...any('w1', 'w2')], replies: { w1: [ok('w1')] } }, met, [yes, 'WITNESS_URL']);
await add('url-is-not-utf8', { policy: [log, entry('w1'), entry('w2', 'http://127.0.0.1/<octet:ff>'), ...any('w1', 'w2')], replies: { w1: [ok('w1')] } }, met, [yes, 'WITNESS_URL']);
await add('quorum-not-met', { policy: two, replies: { ...good, w2: [{ status: 503 }] } }, unmet, [yes, 'ADD_CHECKPOINT_HTTP_STATUS']);

// The signal.
await add('signal-with-silent-witness', { policy: either, abortAfterResponses: 1, replies: { w1: [{ ...ok('w1'), after: 'w2' }], w2: [{ silent: true }] } }, met, [yes, 'WITNESS_ABORTED']);
await add('signal-before-start', { policy: two, abort: 'start', replies: good }, unmet, ['WITNESS_ABORTED', 'WITNESS_ABORTED'], { requests: { w1: 0, w2: 0 } });
await add('signal-during-tile-read', { policy: [log, entry('w2'), 'quorum w2'], tile: 'open', replies: { w2: [conflict(1)] } }, unmet, ['WITNESS_ABORTED'], { requests: { w2: 1 } });

// Checkpoint limits: 64 lines and 1,048,576 bytes.
await add('one-free-line', { fill: { count: 62 }, policy: two, replies: good }, unmet, [yes, 'WITNESS_NO_SPACE']);
await add('two-free-lines', { fill: { count: 61 }, policy: two, replies: good }, met, [yes, yes]);
const lineBytes = Buffer.byteLength(vector.lines.w1.text), empty = Buffer.byteLength(buildNote(vector, { checkpoint: 'next', lines: ['log-next'], fill: { count: 1, bytes: 3 } }));
const fits = Math.floor((1048576 - empty - 2 * lineBytes) / 4) * 3 + 3;
await add('two-lines-fit-in-bytes', { fill: { count: 1, bytes: fits }, policy: two, replies: good }, met, [yes, yes]);
const exact = { count: 1, bytes: fits, pad: (1048576 - empty - 2 * lineBytes) % 4 };
assert.equal(Buffer.byteLength(buildNote(vector, { checkpoint: 'next', lines: ['log-next', 'w1', 'w2'], fill: exact })), 1048576);
await add('two-lines-reach-byte-limit', { fill: exact, policy: two, replies: good }, met, [yes, yes]);
await add('second-line-over-byte-limit', { fill: { count: 1, bytes: fits + 3 }, policy: two, replies: good }, unmet, [yes, 'WITNESS_NO_SPACE']);

// Refused before any request.
const quiet = { requests: { w1: 0, w2: 0 } };
await add('no-log-signature', { lines: ['w3'], policy: two, replies: good }, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', null, quiet);
await add('log-signature-over-other-tree', { lines: ['log-other-next'], policy: two, replies: good }, 'TLOG_POLICY_LOG_SIGNATURE', null, quiet);
await add('listed-witness-line-in-checkpoint', { lines: ['log-next', 'w1'], policy: two, replies: good }, 'WITNESS_COLLECT_LISTED_LINE', null, quiet);
await add('damaged-listed-line-in-checkpoint', { lines: ['log-next', 'w2-damaged'], policy: two, replies: good }, 'WITNESS_COLLECT_LISTED_LINE', null, quiet);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-collect.json', import.meta.url), text);
console.log('witness collect vectors', vector.cases.length, sha(text));
