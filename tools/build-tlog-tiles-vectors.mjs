// Freeze tile paths, required tile lists and the proofs built from tiles. No
// signature is made: a proof needs only the size and root of a checkpoint.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { buildTree, changeFiles } from '../reference/tlog-tiles-fixtures.mjs';
import { formatTilePath, parseTilePath, requiredTiles, subtreeProofFromTiles } from '../reference/tlog-tiles.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const vector = {
  schemaVersion: 1,
  scope: 'C2SP tlog-tiles hash tiles: paths, required tiles and proofs for a range of leaves',
  source: { tiles: 'c2spTiles', subtree: 'mtc', merkleTree: 'rfc6962MerkleHash' },
  recordPrefixAscii: 'certconcord-tlog-tiles-record-', chosenPrefixAscii: 'certconcord-tlog-tiles-entry-', cases: [],
};
const add = item => { assert(!vector.cases.some(other => other.id === 'tlog-tiles-' + item.id), item.id); vector.cases.push({ ...item, id: 'tlog-tiles-' + item.id }); };

const path = (id, text, tile) => add({ id: 'path-' + id, kind: 'path', path: text, ...(tile ? { tile: { level: tile[0], index: String(tile[1]), width: tile[2] } } : {}), expected: tile ? 'VALID' : 'TLOG_TILES_PATH' });
path('first', 'tile/0/000', [0, 0, 256]);
path('999', 'tile/0/999', [0, 999, 256]);
path('1000', 'tile/1/x001/000', [1, 1000, 256]);
path('1234067', 'tile/0/x001/x234/067', [0, 1234067, 256]);
path('width-1', 'tile/2/000.p/1', [2, 0, 1]);
path('width-255', 'tile/0/x001/x234/067.p/255', [0, 1234067, 255]);
path('level-63', 'tile/63/000', [63, 0, 256]);
path('index-max', 'tile/0/x072/x057/x594/x037/x927/935', [0, 2n ** 56n - 1n, 256]);
for (const [id, text] of [['level-64', 'tile/64/000'], ['level-leading-zero', 'tile/00/000'], ['level-negative', 'tile/-1/000'], ['extra-x000', 'tile/0/x000/001'],
  ['short-element', 'tile/0/01'], ['four-digits', 'tile/0/1000'], ['missing-x', 'tile/0/001/000'], ['last-with-x', 'tile/0/x001/x000'], ['upper-x', 'tile/0/X001/000'],
  ['width-0', 'tile/0/000.p/0'], ['width-256', 'tile/0/000.p/256'], ['width-leading-zero', 'tile/0/000.p/01'], ['width-missing', 'tile/0/000.p/'],
  ['index-above-max', 'tile/0/x072/x057/x594/x037/x927/936'], ['entries', 'tile/entries/000'], ['leading-slash', '/tile/0/000'], ['trailing-slash', 'tile/0/000/'],
  ['trailing-newline', 'tile/0/000\n'], ['empty', ''], ['too-long', 'tile/0/' + 'x001/'.repeat(12) + '000']]) path(id, text);

const run = (id, tree, size, start, end, { changes, expected = 'VALID', errorPath } = {}) => {
  [size, start, end] = [size, start, end].map(BigInt);
  let required = [];
  if (expected !== 'TLOG_TILES_RANGE') required = requiredTiles(size, start, end).map(tile => tile.path);
  const built = expected === 'TLOG_TILES_RANGE' ? undefined : buildTree(vector, { tree, size: String(size), required });
  const item = { id, kind: 'prove', tree, size: String(size), start: String(start), end: String(end), expected };
  if (built) Object.assign(item, { rootHex: built.root.toString('hex'), required: required.map(name => ({ path: name, sha256: sha(built.files.get(name)) })) });
  if (changes) item.changes = changes;
  if (errorPath) item.errorPath = errorPath;
  let code = 'VALID', result;
  try {
    const { root, files } = built ? changeFiles(vector, built, changes) : { root: Buffer.alloc(32), files: new Map() };
    result = subtreeProofFromTiles({ size, root }, start, end, files);
  } catch (error) {
    code = error.code ?? String(error.stack);
    assert.equal(error.path, errorPath, id);
  }
  assert.equal(code, expected, id);
  if (result) item.result = { rootHex: result.root.toString('hex'), proofHex: result.proof.map(hash => hash.toString('hex')) };
  add(item);
};
const inclusion = (tree, size, index, name = index) => run(`${tree}-size-${size}-index-${name}`, tree, size, index, BigInt(index) + 1n);
for (const size of [1, 2, 255, 256, 257, 511, 512, 65535, 65536, 65537, 70000])
  for (const index of [...new Set([0, 255, 256, 65535, 65536, size - 1])].filter(value => value < size)) inclusion('records', size, index);
for (const [size, olds] of [[256, [0, 1, 255, 256]], [257, [3, 255, 256, 257]], [512, [256, 300]], [65537, [65535, 65536]], [70000, [0, 1, 255, 256, 257, 65536, 65537, 69999, 70000]]])
  for (const old of olds) run(`records-size-${size}-old-${old}`, 'records', size, 0, old);
for (const [start, end] of [[4, 6], [4, 7], [128, 256], [256, 512], [512, 700], [65536, 70000], [69888, 70000], [300, 300], [70000, 70000]])
  run(`records-size-70000-range-${start}-${end}`, 'records', 70000, start, end);
run('empty-tree', 'records', 0, 0, 0);
run('empty-tree-other-root', 'records', 0, 0, 0, { changes: [{ root: 0 }], expected: 'TLOG_TILES_ROOT' });
// Trees near 2^64 leaves.
const big = [['2-63-plus-1', 2n ** 63n + 1n], ['2-64-minus-1', 2n ** 64n - 1n]];
for (const [name, size] of big) for (const [label, index] of [['first', 0n], ['middle', 2n ** 62n + 12345n], ['last', size - 1n]])
  run(`chosen-size-${name}-${label}-index`, 'chosen', size, index, index + 1n);
run('chosen-size-2-62-plus-1-old-3', 'chosen', 2n ** 62n + 1n, 0, 3);
run('chosen-size-2-64-minus-1-old-2-63-plus-1', 'chosen', 2n ** 64n - 1n, 0, 2n ** 63n + 1n);
run('chosen-size-2-64-minus-1-old-2-56', 'chosen', 2n ** 64n - 1n, 0, 2n ** 56n);

// Ranges outside the tree or not aligned.
for (const [id, size, start, end] of [['end-above-size', 300, 256, 301], ['index-equals-size', 300, 300, 301], ['start-above-end', 300, 5, 4], ['unaligned', 300, 1, 3],
  ['unaligned-odd-span', 300, 2, 5], ['no-entry-in-empty-tree', 0, 0, 1], ['size-above-u64', 2n ** 64n, 0, 1]])
  run('range-' + id, 'records', size, start, end, { expected: 'TLOG_TILES_RANGE' });

// Changed tiles. The tree of 70000 leaves needs partial tiles of width 112, 17 and
// 1, and full tiles at levels 0 and 1.
const [low, middle, high] = ['tile/0/273.p/112', 'tile/1/001.p/17', 'tile/2/000.p/1'], parent = 'tile/1/000', leaf = 'tile/0/000';
const bad = (id, changes, expected, errorPath) => run('bad-' + id, 'records', 70000, 0, 1, { changes, expected, errorPath });
for (const [id, name, at] of [['width-112', low, 3583], ['width-17', middle, 0], ['width-1', high, 31]]) bad(`partial-${id}`, [{ flip: name, at }], 'TLOG_TILES_ROOT');
bad('root', [{ root: 31 }], 'TLOG_TILES_ROOT');
bad('parent-tile', [{ flip: parent, at: 8191 }], 'TLOG_TILES_ROOT', parent);
bad('lower-tile-only', [{ flip: leaf, at: 0 }], 'TLOG_TILES_ROOT', leaf);
bad('lower-tile-unused-hash', [{ flip: leaf, at: 8191 }], 'TLOG_TILES_ROOT', leaf);
bad('full-tiles-swapped', [{ swap: [parent, leaf] }], 'TLOG_TILES_ROOT', parent);
for (const [id, name] of [['partial', low], ['parent', parent], ['leaf', leaf]]) bad(`missing-${id}`, [{ drop: name }], 'TLOG_TILES_MISSING', name);
bad('partial-one-hash-short', [{ resize: low, bytes: 111 * 32 }], 'TLOG_TILES_LENGTH', low);
bad('partial-one-hash-long', [{ resize: low, bytes: 113 * 32 }], 'TLOG_TILES_LENGTH', low);
bad('full-one-byte-short', [{ resize: leaf, bytes: 8191 }], 'TLOG_TILES_LENGTH', leaf);
bad('full-one-byte-long', [{ resize: leaf, bytes: 8193 }], 'TLOG_TILES_LENGTH', leaf);
bad('empty-file', [{ resize: low, bytes: 0 }], 'TLOG_TILES_LENGTH', low);
bad('partial-of-other-size', [{ add: 'tile/0/273.p/111', bytes: 111 * 32 }], 'TLOG_TILES_UNREQUESTED', 'tile/0/273.p/111');
bad('unrequested-full', [{ add: 'tile/0/001', bytes: 8192 }], 'TLOG_TILES_UNREQUESTED', 'tile/0/001');
bad('partial-of-full-tile', [{ add: 'tile/0/000.p/1', bytes: 32 }], 'TLOG_TILES_UNREQUESTED', 'tile/0/000.p/1');
bad('partial-and-full', [{ full: low, fill: 'a', keep: true }], 'TLOG_TILES_UNREQUESTED', 'tile/0/273');
bad('full-for-partial-changed-inside', [{ flip: low, at: 3583 }, { full: low, fill: 'a' }], 'TLOG_TILES_ROOT');
for (const fill of ['a', 'b']) run(`full-for-partial-tail-${fill}`, 'records', 70000, 0, 1, { changes: [{ full: low, fill }, { full: high, fill }] });
run('unrequested-for-whole-tree', 'records', 70000, 0, 70000, { changes: [{ add: high, bytes: 32 }], expected: 'TLOG_TILES_UNREQUESTED', errorPath: high });

for (const item of vector.cases.filter(value => value.kind === 'path')) {
  let code = 'VALID';
  try {
    const tile = parseTilePath(item.path);
    assert.deepEqual({ ...tile, index: String(tile.index) }, item.tile);
    assert.equal(formatTilePath(tile), item.path);
  } catch (error) { code = error.code; }
  assert.equal(code, item.expected, item.id);
}
writeFileSync(new URL('../vectors/tlog-tiles.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
const count = kind => vector.cases.filter(item => item.kind === kind).length;
console.log('tlog-tiles vectors', { path: count('path'), prove: count('prove') });
