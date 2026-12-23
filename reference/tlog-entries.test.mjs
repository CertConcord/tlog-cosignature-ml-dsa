import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { leafHash } from '../tools/merkle-consistency-tree.mjs';
import { verifyConsistency } from './consistency.mjs';
import { buildFiles, changeFiles, joinEntries, record } from './tlog-entries-fixtures.mjs';
import { consistencyProofFromTiles, entriesFromTiles, formatEntriesPath, inclusionProofFromTiles, parseEntriesPath, parseTilePath, requiredEntryFiles, requiredTiles } from './tlog-tiles.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-entries.json', import.meta.url)));
const sha = value => createHash('sha256').update(value).digest('hex');
const paths = files => files.map(file => file.path);
const byID = id => vector.cases.find(item => item.id === 'tlog-entries-' + id);
const setup = item => {
  const [size, start, end] = [item.size, item.start, item.end].map(BigInt);
  const { tiles, bundles } = requiredEntryFiles(size, start, end);
  return { size, start, end, tiles, bundles, ...buildFiles(vector, { ...item, tiles: paths(tiles), bundles: paths(bundles) }) };
};
const without = (map, path) => { const copy = new Map(map); copy.delete(path); return copy; };

for (const item of vector.cases) test(item.id, () => {
  if (item.kind === 'path') {
    if (item.expected !== 'VALID') return assert.throws(() => parseEntriesPath(item.path), { code: item.expected });
    const bundle = parseEntriesPath(item.path);
    assert.deepEqual({ ...bundle, index: String(bundle.index) }, item.bundle);
    assert.equal(formatEntriesPath(bundle), item.path);
    return assert.throws(() => parseTilePath(item.path), { code: 'TLOG_TILES_PATH' });
  }
  if (item.expected === 'TLOG_TILES_RANGE') {
    const range = [item.size, item.start, item.end].map(BigInt);
    assert.throws(() => requiredEntryFiles(...range), { code: item.expected });
    return assert.throws(() => entriesFromTiles({ size: range[0], root: Buffer.alloc(32) }, range[1], range[2], new Map()), { code: item.expected });
  }
  const built = setup(item), { size, start, end } = built;
  assert.deepEqual(paths([...built.tiles, ...built.bundles]).map(path => ({ path, sha256: sha(built.files.get(path)) })), item.required);
  assert.equal(built.root.toString('hex'), item.rootHex);
  const { root, files } = changeFiles(built, item.changes);
  let result;
  try { result = entriesFromTiles({ size, root }, start, end, files); } catch (error) {
    assert.equal(error.code, item.expected);
    assert.equal(error.path, item.errorPath);
    return assert.equal(error.index, item.errorIndex === undefined ? undefined : BigInt(item.errorIndex));
  }
  assert.equal(item.expected, 'VALID');
  assert.deepEqual({ count: result.length, sha256: sha(joinEntries(result.map(value => value.entry))) }, item.result);
  assert.deepEqual(result.map(value => value.index), Array.from({ length: Number(end - start) }, (_, i) => start + BigInt(i)));
  for (const { index, entry } of result) assert.deepEqual(entry, record(vector, item.zeroEntries ?? {}, String(index)));
});

test('the entries after the width of a partial bundle change nothing', () => {
  const plain = setup({ ...byID('full-for-partial-tail-a') });
  const expected = sha(joinEntries(entriesFromTiles(plain, plain.start, plain.end, plain.files).map(value => value.entry)));
  for (const id of ['full-for-partial-tail-a', 'full-for-partial-tail-b', 'full-bundle-with-partial-tile']) assert.equal(byID(id).result.sha256, expected);
});

test('a monitor verifies consistency and then takes exactly the new entries', () => {
  for (const [oldSize, size] of [[1n, 257n], [256n, 257n], [300n, 600n], [512n, 600n], [600n, 1000n]]) {
    const oldRoot = buildFiles(vector, { tree: 'records', size: oldSize, tiles: [], bundles: [] }).root;
    const proofTiles = paths(requiredTiles(size, 0n, oldSize));
    const { root, files } = buildFiles(vector, { tree: 'records', size, tiles: proofTiles, bundles: [] });
    const step = consistencyProofFromTiles({ size, root }, oldSize, files);
    assert.deepEqual(step.oldRoot, oldRoot);
    assert.equal(verifyConsistency(oldSize, size, oldRoot, root, step.proof), true);
    const fresh = setup({ tree: 'records', size, start: oldSize, end: size });
    const entries = entriesFromTiles({ size, root }, oldSize, size, fresh.files);
    assert.deepEqual(entries.map(value => value.index), Array.from({ length: Number(size - oldSize) }, (_, i) => oldSize + BigInt(i)));
  }
});

test('a returned entry has the leaf hash of its inclusion proof', () => {
  const size = 600n, index = 258n, built = setup({ tree: 'records', size, start: index, end: index + 1n });
  const [{ entry }] = entriesFromTiles(built, index, index + 1n, built.files);
  const tiles = buildFiles(vector, { tree: 'records', size, tiles: paths(requiredTiles(size, index, index + 1n)), bundles: [] });
  assert.deepEqual(inclusionProofFromTiles(built, index, tiles.files).leafHash, leafHash(entry));
});

test('only files of the given size are listed', () => {
  const { tiles, bundles } = requiredEntryFiles(600n, 250n, 260n);
  assert.deepEqual(paths(tiles), ['tile/1/000.p/2', 'tile/0/002.p/88', 'tile/0/000', 'tile/0/001']);
  assert.deepEqual(paths(bundles), ['tile/entries/000', 'tile/entries/001']);
  assert.deepEqual(paths(requiredEntryFiles(600n, 599n, 600n).bundles), ['tile/entries/002.p/88']);
  assert.deepEqual(requiredEntryFiles(600n, 300n, 300n), { tiles: [], bundles: [] });
});

test('inputs are exact and copied', () => {
  const { size, start, end, root, files, bundles } = setup(byID('size-600-range-300-600')), tree = { size, root }, path = bundles[0].path;
  for (const value of [undefined, {}, [...files], new Proxy(files, {})])
    assert.throws(() => entriesFromTiles(tree, start, end, value), { code: 'TLOG_TILES_INPUT' });
  for (const value of [undefined, root.toString('hex'), root.subarray(1)])
    assert.throws(() => entriesFromTiles({ size, root: value }, start, end, files), { code: 'TLOG_TILES_INPUT' });
  const bytes = files.get(path);
  const hidden = Buffer.from(bytes);
  Object.defineProperty(hidden, 'byteLength', { value: 1 });
  assert.equal(entriesFromTiles(tree, start, end, new Map(files).set(path, hidden)).length, 300);
  for (const value of [undefined, bytes.toString('hex'), new Proxy(bytes, {}), new Uint16Array(4096), bytes.buffer, Buffer.alloc(65537 * 256 + 1)])
    assert.throws(() => entriesFromTiles(tree, start, end, new Map(files).set(path, value)), { code: 'TLOG_TILES_ENTRIES', path });
  for (const [from, to] of [[0, 1n], [0n, 1], [-1n, 1n], [0n, size + 1n]]) {
    assert.throws(() => entriesFromTiles(tree, from, to, files), { code: 'TLOG_TILES_RANGE' });
    assert.throws(() => requiredEntryFiles(size, from, to), { code: 'TLOG_TILES_RANGE' });
  }
  assert.throws(() => entriesFromTiles(tree, start, end, without(files, path)), { code: 'TLOG_TILES_MISSING', path });
  for (const value of [{ index: 0 }, { index: -1n }, { index: 2n ** 56n }, { index: 0n, width: 0 }, { index: 0n, width: 257 }])
    assert.throws(() => formatEntriesPath(value), { code: 'TLOG_TILES_PATH' });
  for (const value of [null, 'tile/entries/', 'x']) assert.throws(() => parseEntriesPath(value), { code: 'TLOG_TILES_PATH' });
  const result = entriesFromTiles(tree, start, end, files), before = sha(joinEntries(result.map(value => value.entry)));
  // A returned entry has its own memory, without the rest of the bundle.
  for (const { entry } of result) assert.equal(entry.buffer.byteLength, entry.length);
  for (const value of files.values()) value.fill(0);
  assert.equal(sha(joinEntries(result.map(value => value.entry))), before);
});
