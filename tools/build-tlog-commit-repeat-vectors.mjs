// Freeze calls that repeat an append whose result is not known, with a fixed order of the
// operations. All signatures are ML-DSA-87, and the private key is not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { emptyTreeHash } from '../reference/consistency.mjs';
import { entriesOf, expectedOf, runCase } from '../reference/tlog-commit-fixtures.mjs';
import { appendEntries } from '../reference/tlog-tiles.mjs';

const at = 1700000100, origin = 'log.example/repeat';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'Repeating an append of a tiled log after the result of its state write was lost',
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
  const item = { id: 'tlog-commit-repeat-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, typeof value === 'number' ? { count: value } : value])), steps };
  const { outcome } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint)
    answer.checkpoint = Object.keys(vector.checkpoints).find(name => vector.checkpoints[name].text === answer.checkpoint) ?? assert.fail(id);
  assert.equal(expectedOf(outcome), expected, id);
  vector.cases.push({ ...item, expected, ...outcome });
}

const LOST = 'TLOG_COMMIT_STORE_UNKNOWN', of = (name, count = 3, extra = {}) => ({ count, as: 'a', repeats: name, ...extra });
const ready = id => [`${id} read`, `${id} readFiles`], a = fault => [...ready('a'), `a replace ${fault}`];
const [lost, written, late] = ['throw', 'write-then-throw', 'late'].map(a), b = ['b start', 'b finish'], d = ['d start', 'd finish'];
const two = { a: 3, b: of('a') }, three = { ...two, c: 3 }, again = { ...two, d: of('b') };

// Whether the first write took effect, and what follows it.
await add('not-written', 300, two, [...lost, ...b], `${LOST}_AND_PUBLISHED_303`);
await add('written', 300, two, [...written, ...b], `${LOST}_AND_PUBLISHED_303`);
await add('not-written-and-another-append', 300, three, [...lost, 'c finish', ...b], `${LOST}_AND_PUBLISHED_306_AND_PUBLISHED_303`);
await add('written-and-another-append', 300, three, [...written, 'c finish', ...b], `${LOST}_AND_UNSIGNED_303_AND_PUBLISHED_306`);
// The first write takes effect after its call has failed.
await add('late-before-the-repeated-call', 300, two, [...late, 'a late', ...b], `${LOST}_AND_PUBLISHED_303`);
await add('late-after-the-repeated-call-has-read', 300, two, [...late, 'b start', ...ready('b'), 'a late', 'b replace', 'b finish'], `${LOST}_AND_PUBLISHED_303`);
await add('late-after-the-repeated-call-has-written', 300, two, [...late, 'b start', ...ready('b'), 'b replace', 'a late', 'b finish'], `${LOST}_AND_PUBLISHED_303`);
await add('late-after-another-append', 300, three, [...late, 'c finish', 'b start', ...ready('b'), 'a late', 'b replace', 'b finish'], `${LOST}_AND_PUBLISHED_306_AND_PUBLISHED_303`);

const first = ['a read'];
await add('first-entries-not-written', null, two, [...first, 'a replace throw', ...b], `${LOST}_AND_PUBLISHED_3`);
await add('first-entries-written', null, two, [...first, 'a replace write-then-throw', ...b], `${LOST}_AND_PUBLISHED_3`);
await add('first-entries-not-written-and-another-append', null, three, [...first, 'a replace throw', 'c finish', ...b], `${LOST}_AND_PUBLISHED_6_AND_PUBLISHED_3`);
await add('over-a-full-bundle', 255, three, [...written, 'c finish', ...b], `${LOST}_AND_UNSIGNED_258_AND_PUBLISHED_261`);

// Which entries are at the size from which the first call started.
await add('only-the-last-entry-is-different', 300, { ...two, c: { count: 3, as: 'a', changed: 2 } }, [...lost, 'c finish', ...b], `${LOST}_AND_PUBLISHED_306_AND_PUBLISHED_303`);
await add('the-same-entries-one-place-later', 300, { ...two, c: 1, d: { count: 3, as: 'a' } }, [...lost, 'c finish', 'd finish', ...b], `${LOST}_AND_PUBLISHED_307_AND_PUBLISHED_301_AND_PUBLISHED_304`);
await add('only-the-first-entries', 300, { ...two, c: { count: 2, as: 'a' } }, [...lost, 'c finish', ...b], `${LOST}_AND_PUBLISHED_305_AND_PUBLISHED_302`);
await add('the-same-entries-of-another-call', 300, { ...two, c: { count: 3, as: 'a' } }, [...lost, 'c finish', ...b], `${LOST}_AND_PUBLISHED_303_AND_PUBLISHED_303`);
await add('entries-in-several-bundles', 300, { a: 300, b: of('a', 300), c: 3 }, [...written, 'c finish', ...b], `${LOST}_AND_UNSIGNED_600_AND_PUBLISHED_603`);

// The repeated call fails before it is known whether the entries are in the log.
const over = [...written, 'c finish', 'b start', 'b read'], four = { ...three, d: of('b') };
await add('busy-after-a-late-write', 300, { a: 3, b: of('a', 3, { attempts: 1 }), d: of('b') }, [...late, 'b start', ...ready('b'), 'a late', 'b replace', ...d], `${LOST}_AND_TLOG_COMMIT_BUSY_UNKNOWN_AND_PUBLISHED_303`);
await add('read-throw', 300, again, [...written, 'b start', 'b read throw', ...d], `${LOST}_AND_TLOG_COMMIT_READ_UNKNOWN_AND_PUBLISHED_303`);
await add('entry-file-read-throw', 300, four, [...over, 'b readFile throw', ...d], `${LOST}_AND_TLOG_COMMIT_READ_UNKNOWN_AND_PUBLISHED_306_AND_UNSIGNED_303`);
await add('entry-file-missing', 300, three, [...over, 'remove tile/entries/001.p/50', 'b finish'], `${LOST}_AND_TLOG_TILES_MISSING_UNKNOWN_AND_PUBLISHED_306`);
await add('entry-file-changed', 300, three, [...over, 'change tile/entries/001.p/50', 'b finish'], `${LOST}_AND_TLOG_TILES_ENTRIES_UNKNOWN_AND_PUBLISHED_306`);
// The file has the right form and other entries, so only the root of the state shows the fault.
await add('entry-changed', 300, three, [...over, 'change tile/entries/001.p/50 1000', 'b finish'], `${LOST}_AND_TLOG_TILES_ENTRY_HASH_UNKNOWN_AND_PUBLISHED_306`);
await add('tile-changed', 300, three, [...over, 'change tile/0/001.p/50', 'b finish'], `${LOST}_AND_TLOG_TILES_ROOT_UNKNOWN_AND_PUBLISHED_306`);
await add('file-of-the-first-call-fails', 300, again, [...written, 'b start', 'b read', 'b writeFile throw', ...d], `${LOST}_AND_TLOG_COMMIT_FILE_UNKNOWN_AND_PUBLISHED_303`);
await add('not-known-again', 300, again, [...lost, 'b start', ...ready('b'), 'b replace throw', ...d], `${LOST}_AND_${LOST}_AND_PUBLISHED_303`);
await add('two-writes-without-a-result', 300, again, [...late, 'b start', ...ready('b'), 'b replace write-then-throw', 'a late', ...d], `${LOST}_AND_${LOST}_AND_PUBLISHED_303`);

// The repeated call fails after this is known.
await add('added-again-and-not-known-again', 300, four, [...lost, 'c finish', 'b start', 'b read', 'b readFiles', 'b replace write-then-throw', ...d], `${LOST}_AND_${LOST}_AND_PUBLISHED_303_AND_PUBLISHED_306`);
await add('added-again-and-busy', 300, { a: 3, b: of('a', 3, { attempts: 1 }), c: 3, d: 3 }, [...lost, 'c finish', 'b start', ...ready('b'), 'd finish', 'b replace'], `${LOST}_AND_TLOG_COMMIT_BUSY_NOT_COMMITTED_AND_PUBLISHED_303_AND_PUBLISHED_306`);
await add('found-and-the-signer-fails', 300, two, [...written, 'b start', 'b read', 'b writeFiles', 'b replace', 'b readFiles', 'b read', 'b sign throw'], `${LOST}_AND_TLOG_COMMIT_SIGNER_COMMITTED_303`);

// The state does not continue the given one.
const tree = (name, size) => appendEntries({ size: 0n, root: emptyTreeHash }, entriesOf(vector.recordPrefixAscii + name + '-', size), new Map());
const from = (name, size) => ({ b: { count: 3, repeats: 'none', previous: { size: String(size), rootHex: tree(name, size).root.toString('hex') } } });
for (const [id, name, size] of [['a-smaller-state', 'old', 303], ['another-tree-of-the-same-size', 'other', 300], ['another-tree-of-a-smaller-size', 'other', 299]])
  await add(id, 300, from(name, size), b, 'TLOG_COMMIT_READ_UNKNOWN');

// What a caller gets that does not use the setting.
const plain = { a: 3, b: { count: 3, as: 'a' } };
await add('without-the-setting-after-a-write', 300, plain, [...written, 'b finish'], `${LOST}_AND_PUBLISHED_306`);
await add('without-the-setting-and-a-late-write', 300, plain, [...late, ...ready('b'), 'a late', 'b replace', 'b finish'], `${LOST}_AND_PUBLISHED_306`);
await add('without-a-second-call', 300, { a: 3, c: 3 }, [...lost, 'c finish'], `${LOST}_AND_PUBLISHED_303`);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-repeat.json', import.meta.url), text);
console.log('tlog-commit-repeat vectors', vector.cases.length, Object.keys(vector.checkpoints).length, sha(text), text.length);
