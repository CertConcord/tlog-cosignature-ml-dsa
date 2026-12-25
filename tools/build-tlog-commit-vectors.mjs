// Freeze appends to a log whose state and files are in a store that answers later, with a
// fixed order of the operations. All signatures are ML-DSA-87, and the private key is not
// kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase } from '../reference/tlog-commit-fixtures.mjs';

const at = 1700000100, later = at + 5, origin = 'log.example/commit';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'The order of state, files and checkpoint signature when an ML-DSA-87 log appends entries',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at, origin, recordPrefixAscii: 'certconcord-', key: { algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') },
  checkpoints: {}, cases: [],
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

// `calls` gives the number of entries of each call, or its full definition.
async function add(id, initial, calls, steps, expected, extra = {}) {
  const item = { id: 'tlog-commit-' + id, initial, calls: Object.fromEntries(Object.entries(calls).map(([name, value]) =>
    [name, typeof value === 'number' ? { count: value } : value])), steps, ...extra };
  const { outcome } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) {
    const found = Object.keys(vector.checkpoints).find(name => vector.checkpoints[name].text === answer.checkpoint);
    assert.ok(found, id);
    answer.checkpoint = found;
  }
  assert.equal(expectedOf(outcome), expected, id);
  vector.cases.push({ ...item, expected, ...outcome });
}

const one = { a: 3 }, two = { a: 3, b: 3 }, ready = id => [`${id} read`, `${id} readFiles`], [NOT, UNKNOWN] = ['_NOT_COMMITTED', 'TLOG_COMMIT_STORE_UNKNOWN'];
const stored = [...ready('a'), 'a replace'], written = [...stored, 'a writeFiles'], cleared = [...written, 'a replace'], checked = [...cleared, 'a read'];

await add('growth', 300, one, [...checked, 'a sign', 'a publish'], 'PUBLISHED_303');
await add('first-entries', null, one, ['a read', 'a replace', 'a writeFiles', 'a replace', 'a read', 'a sign', 'a publish'], 'PUBLISHED_3');
await add('first-entries-after-a-stored-empty-tree', 0, one, ['a finish'], 'PUBLISHED_3');
await add('full-bundle', 253, one, ['a finish'], 'PUBLISHED_256');
await add('over-a-full-bundle', 255, one, ['a finish'], 'PUBLISHED_258');
await add('three-bundles', 300, { a: 600 }, ['a finish'], 'PUBLISHED_900');
await add('no-entries', 300, { a: 0 }, ['a read', 'a readFiles', 'a read', 'a sign', 'a publish'], 'PUBLISHED_300');
await add('no-entries-in-an-empty-log', null, { a: 0 }, ['a read', 'a read', 'a sign', 'a publish'], 'PUBLISHED_0');
await add('one-after-the-other', 300, two, ['a finish', `time ${later}`, 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_306');
await add('time-is-read-before-the-signature', 300, one, [...cleared, `time ${later}`, 'a finish'], 'PUBLISHED_303');

// Two calls from one size. The partial files of both would have the same paths.
const both = [...ready('a'), ...ready('b'), 'a replace', 'b replace'];
await add('two-calls-the-first-writes-first', 300, two, [...both, 'a finish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_306');
await add('two-calls-the-second-writes-first', 300, two, [...both, 'b finish', 'a finish'], 'UNSIGNED_303_AND_PUBLISHED_306');
await add('two-calls-write-the-same-files-in-turn', 300, two, [...both, 'a writeFile', 'b read', 'b writeFile', 'a writeFile', 'b writeFiles', 'b finish', 'a finish'], 'UNSIGNED_303_AND_PUBLISHED_306');
await add('loser-with-one-attempt', 300, { a: 3, b: { count: 3, attempts: 1 } }, [...both, 'a finish'], `PUBLISHED_303_AND_TLOG_COMMIT_BUSY${NOT}`);
await add('two-first-calls', null, two, ['a read', 'b read', 'a replace', 'b replace', 'a finish', 'b finish'], 'PUBLISHED_3_AND_PUBLISHED_6');
await add('two-calls-of-other-lengths', 254, { a: 1, b: 5 }, [...both, 'b finish', 'a finish'], 'UNSIGNED_255_AND_PUBLISHED_260');
await add('three-calls', 300, { a: 1, b: 2, c: 3 }, [...ready('a'), ...ready('b'), ...ready('c'), 'c replace', 'a replace', 'b replace', ...['c', 'a', 'b'].map(id => id + ' finish')], 'PUBLISHED_304_AND_PUBLISHED_306_AND_PUBLISHED_303');
await add('loser-has-no-entries', 300, { a: 3, b: 0 }, [...ready('b'), 'a finish', 'b read'], 'PUBLISHED_303_AND_UNSIGNED_300');
await add('files-emptied-between-read-and-replace', 300, { a: 3, b: 3, c: 2 }, [...stored, 'b read', 'c read', 'c writeFiles', 'c replace', 'b writeFiles', 'b replace', 'b readFiles', 'b replace', 'b finish'], 'STOPPED_AND_PUBLISHED_306_AND_STOPPED');
await add('emptied-after-a-larger-state', 300, two, [...written, 'b read', 'b writeFiles', 'b replace', 'b readFiles', 'b replace', 'a replace', 'a read'], 'UNSIGNED_303_AND_STOPPED');
await add('larger-state-between-the-read-and-the-signature', 300, two, [...checked, 'b finish', 'a sign'], 'UNSIGNED_303_AND_PUBLISHED_306');
// The slow call has no checkpoint of its own. The larger one, which covers its entries, comes from the other call or from one without entries.
await add('no-checkpoint-and-the-larger-one-is-published', 300, { a: 3, b: 3, c: 0 }, [...stored, 'b finish', 'a finish', `time ${later}`, 'c finish'], 'UNSIGNED_303_AND_PUBLISHED_306_AND_PUBLISHED_306');
await add('no-checkpoint-and-the-larger-call-stops', 300, { a: 3, b: 3, c: 0 }, [...stored, 'b read', 'b writeFiles', 'b replace', 'b readFiles', 'b replace', 'a finish', 'c finish'], 'UNSIGNED_303_AND_STOPPED_AND_PUBLISHED_306');
await add('slow-writer-after-a-larger-checkpoint', 300, two, [...stored, 'b finish', 'a finish'], 'UNSIGNED_303_AND_PUBLISHED_306');

const attempts = [];
for (const id of ['a', 'c', 'd', 'e']) attempts.push(...ready('b'), `${id} finish`, 'b replace');
await add('four-attempts-lost', 300, { a: 1, c: 1, d: 1, e: 1, b: 3 }, attempts, `PUBLISHED_301_AND_PUBLISHED_302_AND_PUBLISHED_303_AND_PUBLISHED_304_AND_TLOG_COMMIT_BUSY${NOT}`);
await add('fourth-attempt-succeeds', 300, { a: 1, c: 1, d: 1, b: 3 }, [...attempts.slice(0, 12), 'b finish'], 'PUBLISHED_301_AND_PUBLISHED_302_AND_PUBLISHED_303_AND_PUBLISHED_306');

// The first call stops after each of its steps, and another one follows.
const stops = [['the-read', ['a read'], 305], ['the-old-files', ready('a'), 305], ['the-state', stored, 308], ['one-file', [...stored, 'a writeFile'], 308],
  ['all-files', written, 308], ['the-second-replace', cleared, 308], ['the-last-read', checked, 308], ['the-signature', [...checked, 'a sign'], 308]];
for (const [name, steps, size] of stops) await add('stopped-after-' + name, 300, { a: 3, b: 5 }, [...steps, 'b finish'], `STOPPED_AND_PUBLISHED_${size}`);
await add('stopped-after-one-file-then-no-entries', 300, { a: 3, b: 0 }, [...stored, 'a writeFile', 'b finish'], 'STOPPED_AND_PUBLISHED_303');
await add('stopped-over-a-full-bundle', 255, { a: 3, b: 5 }, [...stored, 'a writeFile', 'b finish'], 'STOPPED_AND_PUBLISHED_263');
await add('two-calls-stopped-in-turn', 300, { a: 3, b: 5, c: 1 }, [...stored, 'a writeFile', 'b read', 'b writeFiles', 'b replace', 'b readFiles', 'b replace', 'b writeFile', 'c finish'], 'STOPPED_AND_STOPPED_AND_PUBLISHED_309');

// Faults before the state is replaced. The entries are not in the log.
for (const fault of ['throw', 'short-root', 'number-size', 'zero-size-other-root', 'no-files', 'bad-path', 'no-value']) await add('read-' + fault, 300, one, [`a read ${fault}`], 'TLOG_COMMIT_READ' + NOT);
await add('old-file-read-throw', 300, one, ['a read', 'a readFiles throw'], 'TLOG_COMMIT_READ' + NOT);
await add('old-file-missing', 300, one, ['a read', 'a readFiles missing'], 'TLOG_TILES_MISSING' + NOT);
await add('old-tile-changed', 300, one, ready('a'), 'TLOG_TILES_ROOT' + NOT, { damagedFiles: ['tile/0/001.p/44'] });
await add('old-entry-changed', 300, one, ready('a'), 'TLOG_TILES_ENTRIES' + NOT, { damagedFiles: ['tile/entries/001.p/44'] });
await add('no-entries-with-a-changed-tile', 300, { a: 0 }, ready('a'), 'TLOG_TILES_ROOT' + NOT, { damagedFiles: ['tile/0/001.p/44'] });
await add('file-of-the-stopped-call-fails', 300, { a: 3, b: 5 }, [...stored, 'b read', 'b writeFile throw'], `STOPPED_AND_TLOG_COMMIT_FILE${NOT}`);
await add('state-of-another-tree-of-the-same-size', 300, one, [...ready('a'), 'outside', 'a replace', ...ready('a')], 'TLOG_TILES_ROOT' + NOT);

// The result of the write is not known.
await add('replace-throw', 300, { a: 3, b: 5 }, [...ready('a'), 'a replace throw', 'b finish'], UNKNOWN + '_AND_PUBLISHED_305');
await add('replace-write-then-throw', 300, { a: 3, b: 5 }, [...ready('a'), 'a replace write-then-throw', 'b finish'], UNKNOWN + '_AND_PUBLISHED_308');
await add('replace-write-then-throw-then-no-entries', 300, { a: 3, b: 0 }, [...ready('a'), 'a replace write-then-throw', 'b finish'], UNKNOWN + '_AND_PUBLISHED_303');
await add('replace-write-then-throw-then-the-same-entries', 300, { a: 3, b: { count: 3, as: 'a' } }, [...ready('a'), 'a replace write-then-throw', 'b finish'], UNKNOWN + '_AND_PUBLISHED_306');
await add('replace-no-value', 300, one, [...ready('a'), 'a replace no-value'], UNKNOWN);
await add('replace-write-then-one', 300, one, [...ready('a'), 'a replace write-then-one'], UNKNOWN);

// Faults after the state is replaced. The entries are in the log, and a call without entries ends the work.
const DONE = '_COMMITTED_303_AND_PUBLISHED_303', then = { a: 3, b: 0 };
await add('file-throw', 300, then, [...stored, 'a writeFile throw', 'b finish'], 'TLOG_COMMIT_FILE' + DONE);
await add('second-file-false', 300, then, [...stored, 'a writeFile', 'a writeFile false', 'b finish'], 'TLOG_COMMIT_FILE' + DONE);
await add('file-no-value', 300, then, [...stored, 'a writeFile no-value', 'b finish'], 'TLOG_COMMIT_FILE' + DONE);
await add('file-write-then-throw', 300, then, [...stored, 'a writeFile write-then-throw', 'b finish'], 'TLOG_COMMIT_FILE' + DONE);
await add('clock-zero', 300, then, [...cleared, 'time 0', 'a read', `time ${at}`, 'b finish'], 'TLOG_COMMIT_CLOCK' + DONE);
await add('last-read-throw', 300, then, [...cleared, 'a read throw', 'b finish'], 'TLOG_COMMIT_READ' + DONE);
await add('last-read-gives-another-tree-of-the-same-size', 300, { a: 0 }, [...ready('a'), 'outside', 'a read'], 'TLOG_COMMIT_READ' + NOT);
await add('last-read-gives-a-smaller-tree', 300, one, [...cleared, 'outside', 'a read'], 'TLOG_COMMIT_READ_COMMITTED_303');
for (const [fault, code] of [['throw', 'SIGNER'], ['short', 'SIGNATURE'], ['changed', 'SIGNATURE']]) await add('signer-' + fault, 300, then, [...checked, `a sign ${fault}`, 'b finish'], `TLOG_COMMIT_${code}${DONE}`);
for (const fault of ['throw', 'no-value', 'write-then-throw']) await add('publish-' + fault, 300, then, [...checked, 'a sign', `a publish ${fault}`, 'b finish'], 'TLOG_COMMIT_PUBLISH' + DONE);
await add('no-entries-signer-throw', 300, { a: 0 }, [...ready('a'), 'a read', 'a sign throw'], 'TLOG_COMMIT_SIGNER' + NOT);
for (const fault of ['throw', 'false', 'no-value', 'write-then-throw']) await add('second-replace-' + fault, 300, { a: 3, b: 5 }, [...written, `a replace ${fault}`, 'a finish', 'b finish'], 'PUBLISHED_303_AND_PUBLISHED_308');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit.json', import.meta.url), text);
console.log('tlog-commit vectors', vector.cases.length, sha(text), text.length);
