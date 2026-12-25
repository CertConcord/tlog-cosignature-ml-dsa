// Freeze appends of a log whose old partial files are removed, with a fixed order of the operations. All signatures are ML-DSA-87, and the private key is not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, linesOf, runCase } from '../reference/tlog-commit-fixtures.mjs';

const at = 1700000200, origin = 'log.example/removed-file';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'Appends to a tiled log whose old partial files are removed or lost during the call',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at, origin, recordPrefixAscii: 'certconcord-',
  keys: { new: { algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') } },
  answersHavePrevious: true, readsAfterSignature: true, readsAfterMissingFile: true, lines: {}, cases: [],
};

// Each line is signed once and used by every case that signs the same octets.
const signatures = new Map();
function signer(input) {
  const key = input.toString('hex');
  if (!signatures.has(key)) {
    const root = input.subarray(-32), size = input.readBigUInt64BE(input.length - 40), timestamp = input.readBigUInt64BE(13 + origin.length);
    const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) }), stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(timestamp);
    const id = `new-${size}-${root.toString('hex').slice(0, 8)}-${timestamp}`;
    assert.ok(!(id in vector.lines));
    vector.lines[id] = { key: 'new', size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp),
      text: `\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, publicKey), stamp, signature]).toString('base64')}\n` };
    signatures.set(key, { id, signature });
  }
  return signatures.get(key);
}

async function add(id, calls, steps, expected, initial = 250) {
  const item = { id: 'tlog-commit-removed-file-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, { keys: ['new'], ...(typeof value === 'number' ? { count: value } : value) }])), steps };
  const { outcome, notes } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.equal(expectedOf(outcome), expected, id);
  const published = notes.map(note => { const [, size, root] = note.split('\n'); return linesOf(vector, { size, rootHex: Buffer.from(root, 'base64').toString('hex') }, note); });
  vector.cases.push({ ...item, expected, ...outcome, published });
}

const tile = 'tile/0/000.p/250', bundle = 'tile/entries/000.p/250', removed = [`remove ${bundle}`, `remove ${tile}`];
// Call a has read the state of size 250. Call b makes the first tile full, and the partial files are removed.
const two = { a: 3, b: 10 }, overtaken = ['a read', 'b finish', ...removed], missed = [...overtaken, 'a readFiles'];
const B = '_AND_PUBLISHED_260';

await add('both-files', two, [...missed, 'a read', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('tile-only', two, ['a read', 'b finish', removed[1], 'a readFiles', 'a read', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('bundle-only', two, ['a read', 'b finish', removed[0], 'a readFiles', 'a read', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('between-the-reads-of-two-files', two, ['a read', 'a readFile', 'b finish', ...removed, 'a readFile', 'a read', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('after-the-reads', two, ['a read', 'a readFiles', 'b finish', ...removed, 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('two-times', { a: 3, b: 10, c: 253 }, [...missed, 'a read', 'a read', 'c finish', 'remove tile/entries/001.p/4', 'remove tile/0/001.p/4', 'a readFiles', 'a read', 'a finish'],
  'PUBLISHED_516_AND_PUBLISHED_260_AND_PUBLISHED_513');
// A file that no larger state replaces is lost.
await add('lost', { a: 3 }, [...removed, 'a read', 'a readFiles', 'a read'], 'TLOG_TILES_MISSING_NOT_COMMITTED');
await add('lost-and-no-entries', { a: 0 }, [removed[1], 'a read', 'a readFiles', 'a read'], 'TLOG_TILES_MISSING_NOT_COMMITTED');
await add('lost-after-one-repetition', two, [...missed, 'a read', 'a read', 'remove tile/0/001.p/4', 'a readFiles', 'a read'], 'TLOG_TILES_MISSING_NOT_COMMITTED' + B);
// The second read gives no larger state.
for (const [id, fault] of [['throw', 'throw'], ['wrong-form', 'short-root'], ['no-state', 'no-state'], ['smaller-state', 'smaller'], ['another-root', 'other-root']])
  await add('second-read-' + id, { a: 3 }, [...removed, 'a read', 'a readFiles', `a read ${fault}`], 'TLOG_COMMIT_READ_NOT_COMMITTED');
// Another call or a stop between two steps.
await add('stop-before-the-second-read', two, missed, 'STOPPED_AND_PUBLISHED_260');
await add('stop-after-the-second-read', two, [...missed, 'a read'], 'STOPPED_AND_PUBLISHED_260');
await add('files-of-the-larger-state-are-not-written', two, ['a read', 'b read', 'b readFiles', 'b replace', ...removed, 'a readFiles', 'a read', 'a finish'], 'PUBLISHED_263_AND_STOPPED');
await add('larger-state-after-the-second-read', { a: 3, b: 10, c: 2 }, [...missed, 'a read', 'c finish', 'a finish'], 'PUBLISHED_265_AND_PUBLISHED_260_AND_PUBLISHED_262');
await add('removed-file-is-written-again', { ...two, c: 0 }, ['a read', 'a readFiles', 'a replace', 'a writeFile', 'b finish', 'remove tile/entries/000.p/253', 'a finish', 'c finish'],
  'UNSIGNED_253_AND_PUBLISHED_263_AND_PUBLISHED_263');
// Each repetition is one of `attempts`, also the one after a `replace` that returned false.
await add('one-attempt', { a: { count: 3, attempts: 1 }, b: 10 }, [...missed, 'a read'], 'TLOG_COMMIT_BUSY_NOT_COMMITTED' + B);
await add('two-attempts', { a: { count: 3, attempts: 2 }, b: 10 }, [...missed, 'a read', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');
await add('two-attempts-and-a-false-replace', { a: { count: 3, attempts: 2 }, b: 10, c: 2 }, [...missed, 'a read', 'a read', 'a readFiles', 'c finish', 'a replace'],
  'TLOG_COMMIT_BUSY_NOT_COMMITTED_AND_PUBLISHED_260_AND_PUBLISHED_262');
await add('no-entries', { a: 0, b: 10 }, [...missed, 'a read', 'a finish'], 'PUBLISHED_260_AND_PUBLISHED_260');
await add('no-entries-one-attempt', { a: { count: 0, attempts: 1 }, b: 10 }, [...missed, 'a read'], 'TLOG_COMMIT_BUSY_NOT_COMMITTED' + B);
// A fault that is not a missing file is reported also if a larger state is stored.
await add('full-tile-in-its-place', two, ['a read', 'b finish', 'a readFile full', 'a readFile'], 'TLOG_TILES_LENGTH_NOT_COMMITTED' + B);
await add('full-bundle-in-its-place', two, ['a read', 'b finish', 'a readFile', 'a readFile full'], 'TLOG_TILES_ENTRIES_NOT_COMMITTED' + B);
await add('changed-tile', two, ['a read', 'b finish', `change ${tile}`, 'a readFiles'], 'TLOG_TILES_ROOT_NOT_COMMITTED' + B);
await add('read-of-the-file-fails', two, ['a read', 'b finish', 'a readFile throw'], 'TLOG_COMMIT_READ_NOT_COMMITTED' + B);
// A repeated call. The first write of a took effect or did not, and the answer is open until it is known.
const again = (more = {}) => ({ a: 3, b: 10, r: { count: 3, as: 'a', repeats: 'a', ...more } }), failed = fault => ['a read', 'a readFiles', `a replace ${fault}`];
const OPEN = 'TLOG_COMMIT_STORE_UNKNOWN';
await add('repeat-from-the-same-state', again(), [...failed('throw'), 'r start', 'r read', 'b finish', ...removed, 'r readFiles', 'r read', 'r finish'], OPEN + B + '_AND_PUBLISHED_263');
await add('repeat-and-one-attempt', again({ attempts: 1 }), [...failed('throw'), 'r start', 'r read', 'b finish', ...removed, 'r readFiles', 'r read'],
  OPEN + B + '_AND_TLOG_COMMIT_BUSY_UNKNOWN');
await add('repeat-and-the-file-is-lost', again(), [...failed('throw'), ...removed, 'r start', 'r read', 'r readFiles', 'r read'],
  OPEN + '_AND_STOPPED_AND_TLOG_TILES_MISSING_UNKNOWN');
await add('repeat-and-the-second-read-fails', again(), [...failed('throw'), 'r start', 'r read', 'b finish', ...removed, 'r readFiles', 'r read throw'],
  OPEN + B + '_AND_TLOG_COMMIT_READ_UNKNOWN');
const old253 = ['remove tile/entries/000.p/253', 'remove tile/0/000.p/253'], look = ['r start', 'r read', 'r writeFiles', 'r replace'];
await add('repeat-finds-its-entries', again(), [...failed('write-then-throw'), ...look, 'b finish', ...old253, 'r readFiles', 'r read', 'r read', 'r readFiles', 'r finish'],
  OPEN + '_AND_PUBLISHED_263_AND_UNSIGNED_253');
await add('repeat-finds-its-entries-after-a-loss', again(), [...failed('write-then-throw'), ...look, ...old253, 'r readFiles', 'r read'],
  OPEN + '_AND_STOPPED_AND_TLOG_TILES_MISSING_UNKNOWN');
await add('repeat-finds-other-entries-and-then-a-loss', again(), [...failed('throw'), 'b finish', 'r start', 'r read', 'r readFile', 'r readFile', 'r readFile', 'r readFile', 'r readFile', 'remove tile/0/001.p/4', 'r readFiles', 'r read'],
  OPEN + B + '_AND_TLOG_TILES_MISSING_NOT_COMMITTED');
// `record` is called once for each `replace`, and not for a repetition before it.
await add('record', { a: { count: 3, record: true }, b: 10 }, [...missed, 'a read', 'a read', 'a readFiles', 'a record', 'a finish'], 'PUBLISHED_263_AND_PUBLISHED_260');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-removed-file.json', import.meta.url), text);
console.log('tlog-commit-removed-file vectors', vector.cases.length, Object.keys(vector.lines).length, sha(text), text.length);
