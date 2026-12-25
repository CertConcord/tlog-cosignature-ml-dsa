// Freeze appends of a log that changes its ML-DSA-87 key, with a fixed order of the
// operations. All signatures are ML-DSA-87, and the private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, linesOf, runCase, runSettingsCase } from '../reference/tlog-commit-fixtures.mjs';

const at = 1700000100, later = at + 5, origin = 'log.example/key-change';
const pairs = Object.fromEntries(['new', 'old'].map(name => [name, generateKeyPairSync('ml-dsa-87')]));
const collisionPath = 'vectors/mldsa-key-id-collision.json', rotationPath = 'vectors/key-rotation.json';
const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const collision = JSON.parse(read(collisionPath)), rotation = JSON.parse(read(rotationPath));
const spki = key => key.export({ format: 'der', type: 'spki' }).toString('hex');
const vector = {
  schemaVersion: 1,
  scope: 'The checkpoint lines of a tiled log that signs with a new and an old ML-DSA-87 key',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  sourceVectors: { [collisionPath]: sha(read(collisionPath)), [rotationPath]: sha(read(rotationPath)) },
  at, origin, recordPrefixAscii: 'certconcord-',
  keys: Object.fromEntries(Object.entries(pairs).map(([name, { publicKey }]) => [name, { algorithm: 'ml-dsa-87', spkiHex: spki(publicKey) }])),
  lines: {}, cases: [],
};

// Each line is signed once and used by every case that signs the same octets.
const signatures = new Map();
function signer(input, name) {
  const key = `${name} ${input.toString('hex')}`, { publicKey, privateKey } = pairs[name];
  if (!signatures.has(key)) {
    const root = input.subarray(-32), size = input.readBigUInt64BE(input.length - 40), timestamp = input.readBigUInt64BE(13 + origin.length);
    const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) }), stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(timestamp);
    const id = `${name}-${size}-${root.toString('hex').slice(0, 8)}-${timestamp}`;
    assert.ok(!(id in vector.lines));
    vector.lines[id] = { key: name, size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp),
      text: `\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, publicKey), stamp, signature]).toString('base64')}\n` };
    signatures.set(key, { id, signature });
  }
  return signatures.get(key);
}

// `calls` gives the number of entries of each call, which has both keys, or its definition.
async function add(id, initial, calls, steps, expected, lines) {
  const item = { id: 'tlog-commit-previous-key-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, { keys: ['new', 'old'], ...(typeof value === 'number' ? { count: value } : value) }])), steps };
  const { outcome, notes } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.equal(expectedOf(outcome), expected, id);
  const published = notes.map(note => { const [, size, root] = note.split('\n'); return linesOf(vector, { size, rootHex: Buffer.from(root, 'base64').toString('hex') }, note); });
  // The keys of each published checkpoint, in the order of its lines.
  assert.deepEqual(published.map(ids => ids.map(line => vector.lines[line].key).join('+')), lines, id);
  vector.cases.push({ ...item, expected, ...outcome, published });
}

const both = 'new+old', one = { a: 3 }, two = { a: 3, b: 3 }, then = { a: 3, b: 0 };
const ready = id => [`${id} read`, `${id} readFiles`], lost = [...ready('a'), ...ready('b'), 'a replace', 'b replace'];
const checked = [...ready('a'), 'a replace', 'a writeFiles', 'a replace', 'a read'];

await add('growth', 300, one, [...checked, 'a sign', 'a signPrevious', 'a publish'], 'PUBLISHED_303', [both]);
await add('first-entries', null, one, ['a finish'], 'PUBLISHED_3', [both]);
await add('no-entries', 300, { a: 0 }, [...ready('a'), 'a read', 'a sign', 'a signPrevious', 'a publish'], 'PUBLISHED_300', [both]);
await add('no-entries-in-an-empty-log', null, { a: 0 }, ['a finish'], 'PUBLISHED_0', [both]);
// The input of the first key is made before the time changes, and that of the second one after it.
await add('time-passes-during-the-first-signature', 300, one, [...checked, `time ${later}`, 'a finish'], 'PUBLISHED_303', [both]);
await add('two-calls-the-first-writes-first', 300, two, [...lost, 'a finish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_306', [both, both]);
await add('two-calls-the-second-writes-first', 300, two, [...lost, 'b finish', 'a finish'], 'UNSIGNED_303_AND_PUBLISHED_306', [both]);
await add('larger-state-before-the-signatures', 300, two, [...checked, 'b finish', 'a sign', 'a signPrevious'], 'UNSIGNED_303_AND_PUBLISHED_306', [both]);
await add('larger-state-between-the-signatures', 300, two, [...checked, 'a sign', 'b finish', 'a signPrevious'], 'UNSIGNED_303_AND_PUBLISHED_306', [both]);
await add('stopped-after-the-first-signature', 300, then, [...checked, 'a sign', 'b finish'], 'STOPPED_AND_PUBLISHED_303', [both]);
await add('stopped-after-the-second-signature', 300, then, [...checked, 'a sign', 'a signPrevious', 'b finish'], 'STOPPED_AND_PUBLISHED_303', [both]);
await add('publish-throw', 300, then, [...checked, 'a sign', 'a signPrevious', 'a publish throw', 'b finish'], 'TLOG_COMMIT_PUBLISH_COMMITTED_303_AND_PUBLISHED_303', [both]);

// One signer fails. Nothing is published, and a call without entries ends the work.
for (const [name, steps] of [['new', ['a sign']], ['old', ['a sign', 'a signPrevious']]])
  for (const [fault, code] of [['throw', 'SIGNER'], ['short', 'SIGNATURE'], ['changed', 'SIGNATURE']]) {
    const failing = [...steps.slice(0, -1), `${steps.at(-1)} ${fault}`, 'b finish'];
    await add(`${name}-signer-${fault}`, 300, then, [...checked, ...failing], `TLOG_COMMIT_${code}_COMMITTED_303_AND_PUBLISHED_303`, [both]);
    await add(`no-entries-${name}-signer-${fault}`, 300, { a: 0, b: 0 }, [...ready('a'), 'a read', ...failing], `TLOG_COMMIT_${code}_NOT_COMMITTED_AND_PUBLISHED_300`, [both]);
  }

// What a log gets that signs with one key in each call.
const only = (key, count) => ({ count, keys: [key] });
await add('only-the-new-key', 300, { a: only('new', 3) }, ['a finish'], 'PUBLISHED_303', ['new']);
await add('one-key-in-each-of-two-calls', 300, { a: only('new', 3), b: only('old', 0) }, ['a finish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_303', ['new', 'old']);
await add('one-key-in-each-call-and-an-append-between', 300, { a: only('new', 3), b: only('new', 3), c: only('old', 0) }, ['a finish', 'b finish', 'c finish'],
  'PUBLISHED_303_AND_PUBLISHED_306_AND_PUBLISHED_306', ['new', 'new', 'old']);
await add('the-whole-change', 300, { a: only('old', 3), b: 3, c: only('new', 3) }, ['a finish', 'b finish', 'c finish'],
  'PUBLISHED_303_AND_PUBLISHED_306_AND_PUBLISHED_309', ['old', both, 'new']);
await add('another-process-has-only-the-old-key', 300, { a: 3, b: only('old', 3) }, ['a finish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_306', [both, 'old']);

// The settings. A case that is refused does not reach the store; in the last one `read` fails.
const other = (name, path = collisionPath) => ({ vector: path, key: name }), own = name => ({ key: name });
for (const [id, log, publicKey, previousKey, calls, expected] of [
  ['the-same-key-twice', origin, own('new'), own('new'), [], 'TLOG_COMMIT_SETTINGS_NOT_COMMITTED'],
  ['the-same-key-id', collision.collidingName, other('87-87/a'), other('87-87/b'), [], 'TLOG_COMMIT_SETTINGS_NOT_COMMITTED'],
  ['an-ml-dsa-44-key', collision.collidingName, own('new'), other('44-44/a'), [], 'TLOG_COMMIT_SETTINGS_NOT_COMMITTED'],
  ['an-ed25519-key', origin, own('new'), other('log-old', rotationPath), [], 'TLOG_COMMIT_SETTINGS_NOT_COMMITTED'],
  ['a-colliding-key-with-another-one', collision.collidingName, other('87-87/a'), own('old'), ['read'], 'TLOG_COMMIT_READ_NOT_COMMITTED'],
]) {
  const item = { id: 'tlog-commit-previous-key-settings-' + id, origin: log, publicKey, previousKey };
  const outcome = await runSettingsCase(vector, item, { [collisionPath]: collision, [rotationPath]: rotation });
  assert.deepEqual(outcome, { expected, calls }, id);
  vector.cases.push({ ...item, ...outcome });
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-previous-key.json', import.meta.url), text);
console.log('tlog-commit-previous-key vectors', vector.cases.length, Object.keys(vector.lines).length, sha(text), text.length);
