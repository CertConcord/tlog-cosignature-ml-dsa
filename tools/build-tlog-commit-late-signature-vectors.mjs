// Freeze appends of a log with a slow signer, with a fixed order of the operations. All signatures are ML-DSA-87, and the private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, linesOf, runCase } from '../reference/tlog-commit-fixtures.mjs';

const at = 1700000100, origin = 'log.example/late-signature';
const pairs = Object.fromEntries(['new', 'old'].map(name => [name, generateKeyPairSync('ml-dsa-87')]));
const spki = key => key.export({ format: 'der', type: 'spki' }).toString('hex');
const vector = {
  schemaVersion: 1,
  scope: 'The checkpoints of a tiled log whose signer is slower than another append',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at, origin, recordPrefixAscii: 'certconcord-',
  keys: Object.fromEntries(Object.entries(pairs).map(([name, { publicKey }]) => [name, { algorithm: 'ml-dsa-87', spkiHex: spki(publicKey) }])),
  answersHavePrevious: true, readsAfterSignature: true, lines: {}, cases: [],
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

// `calls` gives the number of entries of each call or its definition. `keys` has the keys of all calls.
async function add(id, initial, calls, steps, expected, lines, keys = ['new']) {
  const item = { id: 'tlog-commit-late-signature-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, { keys, ...(typeof value === 'number' ? { count: value } : value) }])), steps };
  const { outcome, notes } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.equal(expectedOf(outcome), expected, id);
  const published = notes.map(note => { const [, size, root] = note.split('\n'); return linesOf(vector, { size, rootHex: Buffer.from(root, 'base64').toString('hex') }, note); });
  // The keys of each published checkpoint, in the order of its lines.
  assert.deepEqual(published.map(ids => ids.map(line => vector.lines[line].key).join('+')), lines, id);
  vector.cases.push({ ...item, expected, ...outcome, published });
}

const two = { a: 3, b: 3 }, then = { a: 3, b: 0 };
const ready = id => [`${id} read`, `${id} readFiles`], stored = id => [...ready(id), `${id} replace`];
const checked = id => [...stored(id), `${id} writeFiles`, `${id} replace`, `${id} read`];
const COVERED = 'UNSIGNED_303_AND_PUBLISHED_306';

for (const [prefix, keys, signs] of [['', ['new'], id => [`${id} sign`]], ['two-keys-', ['new', 'old'], id => [`${id} sign`, `${id} signPrevious`]]]) {
  const line = keys.join('+'), signed = id => [...checked(id), ...signs(id), `${id} read`];
  const put = (id, calls, steps, expected, count) => add(prefix + id, 300, calls, steps, expected, Array(count).fill(line), keys);
  await put('the-same-state', { a: 3 }, [...signed('a'), 'a publish'], 'PUBLISHED_303', 1);
  // Call a has read the state, and call b stores a larger one before the signature of a is ready.
  await put('larger-state-signed-and-not-published', two, [...checked('a'), ...signed('b'), ...signs('a'), 'a read', 'b finish'], COVERED, 1);
  await put('larger-state-published', two, [...checked('a'), 'b finish', ...signs('a'), 'a read'], COVERED, 1);
  await put('larger-state-not-signed', two, [...checked('a'), ...stored('b'), ...signs('a'), 'a read', 'b finish'], COVERED, 1);
  if (keys.length === 2) await put('larger-state-between-the-signatures', two, [...checked('a'), 'a sign', ...signed('b'), 'a signPrevious', 'a read', 'b finish'], COVERED, 1);
  await put('read-throw', then, [...checked('a'), ...signs('a'), 'a read throw', 'b finish'], 'TLOG_COMMIT_READ_COMMITTED_303_AND_PUBLISHED_303', 1);
}

const one = ['new'], slow = [...checked('a'), 'a sign'], none = [...ready('a'), 'a read'];
// The larger state is stored after the second read, so the signature of a was complete before it.
await add('larger-state-after-the-read', 300, two, [...slow, 'a read', ...checked('b'), 'b sign', 'b read', 'a publish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_306', ['new', 'new']);
await add('larger-state-published-after-the-read', 300, two, [...slow, 'a read', 'b finish', 'a publish'], 'SIGNED_303_AND_PUBLISHED_306', one);
await add('smaller-state', 300, { a: 3 }, [...slow, 'outside', 'a read'], 'TLOG_COMMIT_READ_COMMITTED_303', []);
await add('another-root', 300, { a: 0 }, [...none, 'a sign', 'outside', 'a read'], 'TLOG_COMMIT_READ_NOT_COMMITTED', []);
await add('no-entries', 300, { a: 0, b: 3 }, [...none, 'b finish', 'a sign', 'a read'], 'UNSIGNED_300_AND_PUBLISHED_303', one);
await add('no-entries-read-throw', 300, { a: 0 }, [...none, 'a sign', 'a read throw'], 'TLOG_COMMIT_READ_NOT_COMMITTED', []);
await add('signer-throw', 300, two, [...checked('a'), 'b finish', 'a sign throw'], 'TLOG_COMMIT_SIGNER_COMMITTED_303_AND_PUBLISHED_306', one);
await add('stop-before-the-read', 300, then, [...slow, 'b finish'], 'STOPPED_AND_PUBLISHED_303', one);
await add('two-slow-signers', 300, { a: 3, b: 3, c: 3 }, [...checked('a'), ...checked('b'), 'c finish', 'b sign', 'b read', 'a sign', 'a read'],
  'UNSIGNED_303_AND_UNSIGNED_306_AND_PUBLISHED_309', one);
// Each append stores its state before the signature of the one before it is complete. Nothing is
// published until an append has no other one behind it.
await add('each-signer-is-slower-than-the-next-append', 300, { a: 3, b: 3, c: 3, d: 3 },
  [...checked('a'), ...checked('b'), 'a sign', 'a read', ...checked('c'), 'b sign', 'b read', ...checked('d'), 'c sign', 'c read', 'd finish'],
  'UNSIGNED_303_AND_UNSIGNED_306_AND_UNSIGNED_309_AND_PUBLISHED_312', one);
await add('larger-call-stops-and-a-call-without-entries', 300, { a: 3, b: 3, c: 0 }, [...checked('a'), ...stored('b'), 'a sign', 'a read', 'c finish'],
  'UNSIGNED_303_AND_STOPPED_AND_PUBLISHED_306', one);
// The entries were found in the log by a repeated call, whose signer is slow.
const found = id => [`${id} start`, `${id} read`, `${id} writeFiles`, `${id} replace`, `${id} readFiles`, `${id} read`, 'c finish', `${id} sign`, `${id} read`];
await add('repeat', 300, { a: 3, b: { count: 3, as: 'a', repeats: 'a' }, c: 3 }, [...ready('a'), 'a replace write-then-throw', ...found('b')],
  'TLOG_COMMIT_STORE_UNKNOWN_AND_UNSIGNED_303_AND_PUBLISHED_306', one);
await add('record', 300, { a: { count: 3, record: true }, b: { count: 3, as: 'a', record: true, restarts: true }, c: 3 }, [...ready('a'), 'a record', 'a replace', ...found('b')],
  'STOPPED_AND_UNSIGNED_303_AND_PUBLISHED_306', one);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-late-signature.json', import.meta.url), text);
console.log('tlog-commit-late-signature vectors', vector.cases.length, Object.keys(vector.lines).length, sha(text), text.length);
