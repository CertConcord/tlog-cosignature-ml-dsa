// Freeze entry bundle paths, required file lists and authenticated entry ranges.
// No signature is made: the size and root stand for a verified checkpoint.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { buildFiles, changeFiles, joinEntries } from '../reference/tlog-entries-fixtures.mjs';
import { entriesFromTiles, formatEntriesPath, parseEntriesPath, requiredEntryFiles } from '../reference/tlog-tiles.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const vector = {
  schemaVersion: 1,
  scope: 'C2SP tlog-tiles entry bundles: paths, required files and authenticated entry ranges',
  source: { tiles: 'c2spTiles', merkleTree: 'rfc6962MerkleHash' },
  recordPrefixAscii: 'certconcord-tlog-entries-record-', sparsePrefixAscii: 'certconcord-tlog-entries-hash-', cases: [],
};
const add = item => { assert(!vector.cases.some(other => other.id === 'tlog-entries-' + item.id), item.id); vector.cases.push({ ...item, id: 'tlog-entries-' + item.id }); };

const path = (id, text, bundle) => {
  let expected = 'VALID';
  try {
    const parsed = parseEntriesPath(text);
    assert.deepEqual(parsed, { index: BigInt(bundle[0]), width: bundle[1] });
    assert.equal(formatEntriesPath(parsed), text);
  } catch (error) { expected = error.code; }
  assert.equal(expected, bundle ? 'VALID' : 'TLOG_TILES_PATH', id);
  add({ id: 'path-' + id, kind: 'path', path: text, ...(bundle ? { bundle: { index: String(bundle[0]), width: bundle[1] } } : {}), expected });
};
path('first', 'tile/entries/000', [0, 256]);
path('partial', 'tile/entries/x001/x234/067.p/255', [1234067, 255]);
path('index-max', 'tile/entries/x072/x057/x594/x037/x927/935', [2n ** 56n - 1n, 256]);
for (const [id, text] of [['hash-tile', 'tile/0/000'], ['level', 'tile/0/entries/000'], ['width-0', 'tile/entries/000.p/0'], ['width-256', 'tile/entries/000.p/256'],
  ['extra-x000', 'tile/entries/x000/001'], ['index-above-max', 'tile/entries/x072/x057/x594/x037/x927/936'], ['repeated', 'tile/entries/entries/000'],
  ['trailing-newline', 'tile/entries/000\n']]) path(id, text);

const run = (id, size, start, end, { tree = 'records', zeroEntries, changes, expected = 'VALID', errorPath, errorIndex } = {}) => {
  [size, start, end] = [size, start, end].map(BigInt);
  const item = { id, kind: 'entries', tree, size: String(size), start: String(start), end: String(end), ...(zeroEntries ? { zeroEntries } : {}), expected };
  let built = { root: Buffer.alloc(32), files: new Map() }, result, code = 'VALID';
  if (expected !== 'TLOG_TILES_RANGE') {
    const { tiles, bundles } = requiredEntryFiles(size, start, end);
    built = buildFiles(vector, { tree, size, zeroEntries, tiles: tiles.map(file => file.path), bundles: bundles.map(file => file.path) });
    Object.assign(item, { rootHex: built.root.toString('hex'), required: [...tiles, ...bundles].map(file => ({ path: file.path, sha256: sha(built.files.get(file.path)) })) });
  }
  if (changes) item.changes = changes;
  if (errorPath) item.errorPath = errorPath;
  if (errorIndex !== undefined) item.errorIndex = String(errorIndex);
  const { root, files } = changeFiles(built, changes);
  try { result = entriesFromTiles({ size, root }, start, end, files); } catch (error) {
    code = error.code ?? String(error.stack);
    assert.equal(code, expected, id);
    assert.deepEqual([error.path, error.index], [errorPath, errorIndex === undefined ? undefined : BigInt(errorIndex)], id);
  }
  assert.equal(code, expected, id);
  // The hash covers the returned entries, each after its uint16 length.
  if (result) item.result = { count: result.length, sha256: sha(joinEntries(result.map(value => value.entry))) };
  add(item);
};
for (const [size, start, end] of [[1, 0, 1], [255, 0, 255], [256, 0, 256], [256, 255, 256], [257, 0, 257], [257, 256, 257], [257, 255, 257], [257, 3, 4],
  [600, 250, 260], [600, 0, 256], [600, 256, 512], [600, 100, 550], [600, 300, 600], [600, 599, 600],
  [70000, 255, 513], [70000, 65530, 65540], [70000, 69800, 70000], [70000, 5, 8]]) run(`size-${size}-range-${start}-${end}`, size, start, end);
for (const [size, at] of [[0, 0], [600, 0], [600, 300], [600, 600]]) run(`size-${size}-empty-at-${at}`, size, at, at);
for (const [name, size] of [['2-63-plus-1', 2n ** 63n + 1n], ['2-64-minus-1', 2n ** 64n - 1n]]) {
  run(`sparse-size-${name}-tail`, size, size - 3n, size, { tree: 'sparse' });
  run(`sparse-size-${name}-middle`, size, 2n ** 62n + 250n, 2n ** 62n + 260n, { tree: 'sparse' });
}
const zeroEntries = { 0: 0, 1: 4, 2: 257, 255: 65535, 256: 65535, 257: 0 };
run('zero-and-longest-entries', 258, 0, 258, { zeroEntries });
run('longest-entry-in-tail', 258, 256, 257, { zeroEntries });

for (const [id, size, start, end] of [['end-above-size', 300, 0, 301], ['start-above-end', 300, 5, 4], ['entry-in-empty-tree', 0, 0, 1], ['size-above-u64', 2n ** 64n, 0, 1]])
  run('range-' + id, size, start, end, { expected: 'TLOG_TILES_RANGE' });

// Entries 250 to 599 of 600 need two full bundles and a partial one of width 88.
const [first, second, last] = ['tile/entries/000', 'tile/entries/001', 'tile/entries/002.p/88'], [leaf, low, high] = ['tile/0/001', 'tile/0/002.p/88', 'tile/1/000.p/2'];
const bad = (id, changes, expected, errorPath, errorIndex) => run('bad-' + id, 600, 250, 600, { changes, expected, errorPath, errorIndex });
const mismatch = 'TLOG_TILES_ENTRY_HASH', malformed = 'TLOG_TILES_ENTRIES', recordBytes = 2 + vector.recordPrefixAscii.length + 3;
bad('entry-in-range', [{ file: second, flip: 2 }], mismatch, second, 256);
bad('entry-outside-range', [{ file: first, flip: 2 }], mismatch, first, 0);
bad('entry-in-partial-bundle', [{ file: last, flip: 2 }], mismatch, last, 512);
bad('entries-swapped', [{ file: second, swap: [7, 9] }], mismatch, second, 263);
bad('bundle-from-other-place', [{ file: second, copy: first }], mismatch, second, 256);
bad('length-prefix', [{ file: second, flip: 1 }], malformed, second);
bad('one-byte-cut', [{ file: second, cut: 1 }], malformed, second);
bad('one-byte-added', [{ file: second, appendHex: '00' }], malformed, second);
bad('one-entry-added', [{ file: second, appendHex: '0000' }], malformed, second);
bad('one-entry-missing', [{ file: last, cut: recordBytes }], malformed, last);
bad('empty-bundle', [{ file: last, cut: 88 * recordBytes }], malformed, last);
bad('missing-bundle', [{ file: last, drop: true }], 'TLOG_TILES_MISSING', last);
bad('missing-tile', [{ file: leaf, drop: true }], 'TLOG_TILES_MISSING', leaf);
bad('level-0-tile', [{ file: leaf, flip: 0 }], 'TLOG_TILES_ROOT', leaf);
bad('partial-level-0-tile', [{ file: low, flip: 0 }], 'TLOG_TILES_ROOT');
bad('parent-tile', [{ file: high, flip: 0 }], 'TLOG_TILES_ROOT');
bad('root', [{ root: 0 }], 'TLOG_TILES_ROOT');
bad('tile-length', [{ file: leaf, cut: 32 }], 'TLOG_TILES_LENGTH', leaf);
bad('unrequested-bundle', [{ file: 'tile/entries/003', appendHex: '0000' }], 'TLOG_TILES_UNREQUESTED', 'tile/entries/003');
bad('bundle-of-other-size', [{ file: 'tile/entries/002.p/87', appendHex: '0000' }], 'TLOG_TILES_UNREQUESTED', 'tile/entries/002.p/87');
bad('partial-and-full-bundle', [{ file: last, full: 256, fill: 'a', keep: true }], 'TLOG_TILES_UNREQUESTED', 'tile/entries/002');
// Entry 1 takes in the first byte of the next length, and all 256 entries still parse.
run('bad-length-prefix-well-formed', 258, 0, 258, { zeroEntries, changes: [{ file: first, flip: 3 }], expected: mismatch, errorPath: first, errorIndex: 1 });
for (const fill of ['a', 'b']) run(`full-for-partial-tail-${fill}`, 600, 250, 600, { changes: [{ file: last, full: 256, fill }, { file: low, full: 256, fill }] });
run('full-bundle-with-partial-tile', 600, 250, 600, { changes: [{ file: last, full: 256, fill: 'a' }] });
bad('full-for-partial-255-entries', [{ file: last, full: 255, fill: 'a' }], malformed, 'tile/entries/002');
bad('full-for-partial-257-entries', [{ file: last, full: 257, fill: 'a' }], malformed, 'tile/entries/002');
bad('full-for-partial-cut', [{ file: last, full: 256, fill: 'a' }, { file: 'tile/entries/002', cut: 1 }], malformed, 'tile/entries/002');
bad('full-for-partial-changed-inside', [{ file: last, flip: 2 }, { file: last, full: 256, fill: 'a' }], mismatch, last, 512);
run('unrequested-for-empty-range', 600, 300, 300, { changes: [{ file: second, appendHex: '0000' }], expected: 'TLOG_TILES_UNREQUESTED', errorPath: second });

writeFileSync(new URL('../vectors/tlog-entries.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
const count = kind => vector.cases.filter(item => item.kind === kind).length;
console.log('tlog-entries vectors', { path: count('path'), entries: count('entries') });
