// Freeze appends that record the state before each write, stop and start again, with a fixed
// order of the operations. All signatures are ML-DSA-87, and the private key is not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase } from '../reference/tlog-commit-fixtures.mjs';

const at = 1700000100, origin = 'log.example/record';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'Repeating an append of a tiled log after its process stopped',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at, origin, recordPrefixAscii: 'certconcord-', key: { algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') },
  answersHavePrevious: true, checkpoints: {}, cases: [],
};

// Each checkpoint is signed once and used by every case that signs the same octets.
const signatures = new Map();
function signer(input) {
  const key = input.toString('hex');
  if (!signatures.has(key)) {
    const root = input.subarray(-32), size = input.readBigUInt64BE(input.length - 40), timestamp = input.readBigUInt64BE(13 + origin.length);
    const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) }), stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(timestamp);
    const id = `${size}-${root.toString('hex').slice(0, 8)}-${timestamp}`;
    assert.ok(!(id in vector.checkpoints));
    const line = Buffer.concat([mlDsa87C2spKeyID(origin, publicKey), stamp, signature]).toString('base64');
    vector.checkpoints[id] = { size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp),
      text: `${origin}\n${size}\n${root.toString('base64')}\n\n\u2014 ${origin} ${line}\n` };
    signatures.set(key, { id, signature });
  }
  return signatures.get(key);
}

async function add(id, initial, calls, steps, expected) {
  const item = { id: 'tlog-commit-record-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, typeof value === 'number' ? { count: value } : value])), steps };
  const { outcome } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint)
    answer.checkpoint = Object.keys(vector.checkpoints).find(name => vector.checkpoints[name].text === answer.checkpoint) ?? assert.fail(id);
  assert.equal(expectedOf(outcome), expected, id);
  vector.cases.push({ ...item, expected, ...outcome });
}

const LOST = 'TLOG_COMMIT_STORE_UNKNOWN', REFUSED = 'TLOG_COMMIT_RECORD_NOT_COMMITTED', OPEN = 'TLOG_COMMIT_RECORD_UNKNOWN';
// `a` is the first call, and the others have its entries. `again` starts from the recorded
// state, and `after` from the `previous` of an error.
const a = { count: 3, record: true }, again = { count: 3, as: 'a', record: true, restarts: true }, after = (name, rest = { record: true }) => ({ count: 3, as: 'a', repeats: name, ...rest });
const ready = id => [`${id} read`, `${id} readFiles`], tried = [...ready('a'), 'a record'], b = ['b start', 'b finish'], d = ['d start', 'd finish'];

await add('one-call', 300, { a }, [...tried, 'a finish'], 'PUBLISHED_303');
await add('an-empty-log', null, { a, b: again }, ['a read', 'a record', 'a replace', ...b], 'STOPPED_AND_PUBLISHED_3');
await add('each-attempt-is-recorded', 300, { a, c: 3 }, [...tried, 'c finish', 'a replace', ...tried, 'a finish'], 'PUBLISHED_306_AND_PUBLISHED_303');
await add('no-entries', 300, { a: { count: 0, record: true } }, ['a finish'], 'PUBLISHED_300');

// The state is written only after `record` has returned true.
const pair = { a, b: again };
await add('record-throw', 300, pair, [...ready('a'), 'a record throw', ...b], `${REFUSED}_AND_PUBLISHED_303`);
await add('record-write-then-throw', 300, pair, [...ready('a'), 'a record write-then-throw', ...b], `${REFUSED}_AND_PUBLISHED_303`);
await add('record-false', 300, pair, [...ready('a'), 'a record false', ...b], `${REFUSED}_AND_PUBLISHED_303`);
await add('record-no-value', 300, pair, [...ready('a'), 'a record no-value', ...b], `${REFUSED}_AND_PUBLISHED_303`);
await add('record-write-then-one', 300, pair, [...ready('a'), 'a record write-then-one', ...b], `${REFUSED}_AND_PUBLISHED_303`);
const lost = [...tried, 'a replace throw'], open = { a, b: after('a'), d: after('b') };
await add('record-throw-while-the-answer-is-open', 300, open, [...lost, 'b start', ...ready('b'), 'b record throw', ...d], `${LOST}_AND_${OPEN}_AND_PUBLISHED_303`);
await add('record-false-while-the-answer-is-open', 300, open, [...lost, 'b start', ...ready('b'), 'b record false', ...d], `${LOST}_AND_${OPEN}_AND_PUBLISHED_303`);
await add('record-throw-after-the-entries-are-not-found', 300, { a, b: after('a'), c: 3 }, [...lost, 'c finish', 'b start', ...ready('b'), 'b record throw'], `${LOST}_AND_${REFUSED}_AND_PUBLISHED_303`);

// The process stops, and a new one repeats the call from the recorded state.
const three = { a, b: again, c: 3 };
await add('stop-before-the-record', 300, pair, [...ready('a'), ...b], 'STOPPED_AND_PUBLISHED_303');
await add('stop-after-the-record', 300, pair, [...tried, ...b], 'STOPPED_AND_PUBLISHED_303');
await add('stop-after-the-record-and-another-append', 300, three, [...tried, 'c finish', ...b], 'STOPPED_AND_PUBLISHED_306_AND_PUBLISHED_303');
await add('stop-after-the-write', 300, pair, [...tried, 'a replace', ...b], 'STOPPED_AND_PUBLISHED_303');
await add('stop-after-the-write-and-another-append', 300, three, [...tried, 'a replace', 'c finish', ...b], 'STOPPED_AND_UNSIGNED_303_AND_PUBLISHED_306');
const second = [...tried, 'c finish', 'a replace', ...tried];
await add('stop-after-the-second-write', 300, three, [...second, 'a replace', ...b], 'STOPPED_AND_PUBLISHED_306_AND_PUBLISHED_303');
await add('stop-after-the-second-record', 300, three, [...second, ...b], 'STOPPED_AND_PUBLISHED_306_AND_PUBLISHED_303');
await add('restart-after-a-success', 300, pair, ['a finish', ...b], 'PUBLISHED_303_AND_PUBLISHED_303');
await add('late-write-after-the-new-process-has-read', 300, pair, [...tried, 'a replace late', 'b start', ...ready('b'), 'a late', 'b finish'], `${LOST}_AND_PUBLISHED_303`);

// The repeated call adds the entries at another place and stops. The `previous` of the first
// error is then out of date.
const stopped = id => [...lost, 'c finish', `${id} start`, ...ready(id)];
await add('stop-in-a-repeated-call', 300, { a, b: after('a'), c: 3, d: again }, [...stopped('b'), 'b record', 'b replace', ...d], `${LOST}_AND_STOPPED_AND_PUBLISHED_303_AND_PUBLISHED_306`);
await add('stop-in-a-repeated-call-without-a-record', 300, { a: 3, b: after('a', {}), c: 3, d: after('a', {}) },
  [...ready('a'), 'a replace throw', 'c finish', 'b start', ...ready('b'), 'b replace', ...d], `${LOST}_AND_STOPPED_AND_PUBLISHED_303_AND_PUBLISHED_309`);

// The first process has not stopped, so two calls for the same entries run at the same time.
await add('the-first-process-goes-on', 300, three, [...tried, 'c finish', ...b, 'a finish'], 'PUBLISHED_309_AND_PUBLISHED_306_AND_PUBLISHED_303');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-record.json', import.meta.url), text);
console.log('tlog-commit-record vectors', vector.cases.length, Object.keys(vector.checkpoints).length, sha(text), text.length);
