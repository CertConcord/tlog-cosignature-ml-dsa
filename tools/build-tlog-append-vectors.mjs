// Freeze the files and roots that new log entries give, and the refused old files.
// No signature is made: the size and root stand for the last checkpoint of the log.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { runCase } from '../reference/tlog-append-fixtures.mjs';

const vector = {
  schemaVersion: 1,
  scope: 'C2SP tlog-tiles files that a log writes for new entries',
  source: { tiles: 'c2spTiles', merkleTree: 'rfc6962MerkleHash' },
  recordPrefixAscii: 'certconcord-tlog-append-record-', otherPrefixAscii: 'certconcord-tlog-append-other-', sparsePrefixAscii: 'certconcord-tlog-append-hash-', cases: [],
};
const add = (id, size, append, { expected = 'VALID', errorPath, errorIndex, files, tree = 'records', ...extra } = {}) => {
  const item = { id: 'tlog-append-' + id, tree, size: String(size), append, ...extra }, { outcome } = runCase(vector, item);
  assert.deepEqual([outcome.expected, outcome.errorPath, outcome.errorIndex], [expected, errorPath, errorIndex], id);
  // `files` is the number of new files of each part.
  if (files) assert.deepEqual(outcome.results.map(result => result.files.length), files, id);
  vector.cases.push({ ...item, ...outcome });
};

for (const [size, count, files] of [[0, 1, 2], [0, 255, 2], [0, 256, 3], [0, 257, 5], [1, 1, 2], [5, 3, 2], [255, 1, 3], [255, 2, 5], [256, 1, 2], [257, 255, 3], [257, 256, 5],
  [300, 700, 7], [511, 1, 3], [512, 1, 2], [700, 1, 2], [65535, 1, 4], [65535, 2, 6], [65536, 1, 2], [65836, 1, 2], [65836, 300, 5]]) add(`size-${size}-plus-${count}`, size, [count], { files: [files] });
for (const [name, size, count] of [['2-56-minus-1', 2n ** 56n - 1n, 1], ['2-56-minus-1', 2n ** 56n - 1n, 2], ['2-63-minus-1', 2n ** 63n - 1n, 1], ['2-63-minus-1', 2n ** 63n - 1n, 300],
  ['2-64-minus-2', 2n ** 64n - 2n, 1]]) add(`size-${name}-plus-${count}`, size, [count], { tree: 'sparse' });

add('in-one-part', 700, [301]);
add('in-three-parts', 700, [1, 299, 1]);
add('from-empty-in-five-parts', 0, [1, 254, 1, 1, 300]);
for (const size of [0, 256, 300]) add(`nothing-to-size-${size}`, size, [0], { files: [0] });
add('nothing-between-two-parts', 300, [1, 0, 1], { files: [2, 0, 2] });
add('shortest-and-longest-entries', 254, [4], { zeroEntries: { 253: 0, 254: 0, 255: 65535, 256: 65535, 257: 0 } });
add('repeated-after-a-part-was-written', 700, [100], { written: 3, files: [5] });
add('repeated-after-all-was-written', 700, [100], { written: 5, files: [5] });
add('two-appends-from-one-size', 300, [10, 10], { forkFrom: true });

// The old tree has 65,836 entries: partial tiles of width 44, 1 and 1, and a bundle of 44.
const [bundle, low, middle, top] = ['tile/entries/257.p/44', 'tile/0/257.p/44', 'tile/1/001.p/1', 'tile/2/000.p/1'];
const bad = (id, changes, expected, errorPath, errorIndex, size = 65836) => add('bad-' + id, size, [1], { changes, expected, errorPath, errorIndex });
const ROOT = 'TLOG_TILES_ROOT', MALFORMED = 'TLOG_TILES_ENTRIES', MISMATCH = 'TLOG_TILES_ENTRY_HASH', UNREQUESTED = 'TLOG_TILES_UNREQUESTED', full = path => path.split('.p/')[0];
for (const [level, file] of [low, middle, top].entries()) bad(`level-${level}-tile`, [{ file, flip: 0 }], ROOT);
bad('last-hash-of-a-tile', [{ file: low, flip: 44 * 32 - 1 }], ROOT);
bad('old-root', [{ root: 0 }], ROOT);
bad('old-root-of-a-smaller-size', [{ rootOfSize: '65835' }], ROOT);
bad('old-root-of-a-larger-size', [{ rootOfSize: '65837' }], ROOT);
bad('old-root-of-the-empty-tree', [{ root: 31 }], ROOT, undefined, undefined, 0);
bad('first-old-entry', [{ file: bundle, flip: 2 }], MISMATCH, bundle, '65792');
bad('last-old-entry', [{ file: bundle, swap: [42, 43] }], MISMATCH, bundle, '65834');
bad('length-prefix', [{ file: bundle, flip: 1 }], MALFORMED, bundle);
bad('bytes-after-the-last-entry', [{ file: bundle, appendHex: '00' }], MALFORMED, bundle);
bad('one-entry-added', [{ file: bundle, appendHex: '0000' }], MALFORMED, bundle);
bad('one-byte-cut', [{ file: bundle, cut: 1 }], MALFORMED, bundle);
bad('tile-length', [{ file: low, cut: 32 }], 'TLOG_TILES_LENGTH', low);
bad('missing-bundle', [{ file: bundle, drop: true }], 'TLOG_TILES_MISSING', bundle);
for (const [level, file] of [low, middle, top].entries()) bad(`missing-level-${level}-tile`, [{ file, drop: true }], 'TLOG_TILES_MISSING', file);
bad('file-that-is-not-required', [{ file: 'tile/entries/256', appendHex: '0000' }], UNREQUESTED, 'tile/entries/256');
bad('file-of-another-size', [{ file: 'tile/0/257.p/43', appendHex: '00' }], UNREQUESTED, 'tile/0/257.p/43');
bad('file-for-the-empty-tree', [{ file: 'tile/0/000.p/1', appendHex: '00'.repeat(32) }], UNREQUESTED, 'tile/0/000.p/1', undefined, 0);
for (const [name, file] of [['level-0-tile', low], ['level-1-tile', middle], ['bundle', bundle]]) {
  bad(`full-${name}-for-the-partial-one`, [{ file, full: 256, fill: 'a' }], UNREQUESTED, full(file));
  bad(`full-${name}-beside-the-partial-one`, [{ file, full: 256, fill: 'a', keep: true }], UNREQUESTED, full(file));
}

// The old files are checked also if there is nothing to add.
add('nothing-with-a-bad-tile', 300, [0], { changes: [{ file: 'tile/0/001.p/44', flip: 0 }], expected: ROOT });
add('nothing-with-a-bad-old-entry', 300, [0], { changes: [{ file: 'tile/entries/001.p/44', flip: 2 }], expected: MISMATCH, errorPath: 'tile/entries/001.p/44', errorIndex: '256' });
add('entry-too-long', 300, [3], { zeroEntries: { 301: 65536 }, expected: MALFORMED, errorIndex: '301' });
add('size-reaches-2-64', 2n ** 64n - 2n, [2], { tree: 'sparse', expected: 'TLOG_TILES_RANGE' });
add('old-size-is-2-64', 2n ** 64n, [1], { tree: 'sparse', expected: 'TLOG_TILES_RANGE' });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-append.json', import.meta.url), text);
console.log('tlog-append vectors', vector.cases.length, createHash('sha256').update(text).digest('hex'), text.length);
