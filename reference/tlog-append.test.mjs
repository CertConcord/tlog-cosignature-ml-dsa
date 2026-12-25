import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';
import { verifyConsistency } from './consistency.mjs';
import { joinEntries } from './tlog-entries-fixtures.mjs';
import { newEntries, oldFiles, runCase, treeOf } from './tlog-append-fixtures.mjs';
import { appendEntries, consistencyProofFromTiles, entriesFromTiles, parseEntriesPath, parseTilePath, requiredAppendFiles, requiredEntryFiles, requiredTiles } from './tlog-tiles.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-append.json', import.meta.url)));
const byID = id => vector.cases.find(item => item.id === 'tlog-append-' + id);
const pick = (store, files) => new Map(files.map(({ path }) => [path, store.get(path)]));
const sameEntries = (a, b) => assert.ok(a.length === b.length && joinEntries(a).equals(joinEntries(b)));
const last = item => item.results.at(-1);

// The readers of the same module take the files of each new size.
function readBack(item, store, trees) {
  const read = (tree, start) => {
    const { tiles, bundles } = requiredEntryFiles(tree.size, start, tree.size);
    return entriesFromTiles(tree, start, tree.size, pick(store, [...tiles, ...bundles])).map(({ entry }) => entry);
  };
  const [old] = trees;
  for (const [i, tree] of trees.entries()) {
    if (item.tree === 'records') {
      const entries = newEntries(vector, item, 0n, Number(tree.size));
      sameEntries(read(tree, 0n), entries);
      assert.deepEqual(tree.root, treeHash(entries.map(leafHash)));
    } else sameEntries(read(tree, old.size), newEntries(vector, item, old.size, Number(tree.size - old.size)));
    for (const earlier of trees.slice(0, i)) {
      const { oldRoot, proof } = consistencyProofFromTiles(tree, earlier.size, pick(store, requiredTiles(tree.size, 0n, earlier.size)));
      assert.deepEqual(oldRoot, earlier.root);
      // An add-checkpoint request, and so this check, admits at most 63 hashes.
      assert.equal(verifyConsistency(earlier.size, tree.size, earlier.root, tree.root, proof), proof.length <= 63);
      if (item.tree === 'records') assert.ok(proof.length <= 63);
    }
  }
}

assert.equal(vector.cases.length, 69);
for (const item of vector.cases) test(item.id, () => {
  const { id, tree, size, append, zeroEntries, changes, written, forkFrom, ...expected } = item;
  const { outcome, store, trees } = runCase(vector, item);
  assert.deepEqual(outcome, expected);
  if (item.expected !== 'VALID') return;
  if (!forkFrom) return readBack(item, store, trees);
  // Each part continues the old tree alone, and the two new trees contradict each other.
  const [old, ...made] = trees;
  made.forEach((next, i) => {
    const files = new Map([...store, ...next.files.map(({ path, bytes }) => [path, bytes])]);
    const entries = [...newEntries(vector, item, 0n, Number(old.size)), ...newEntries(vector, item, old.size, append[i], i > 0)];
    assert.deepEqual(next.root, treeHash(entries.map(leafHash)));
    assert.deepEqual(consistencyProofFromTiles(next, old.size, pick(files, requiredTiles(next.size, 0n, old.size))).oldRoot, old.root);
  });
  assert.equal(made[0].size, made[1].size);
  assert.notDeepEqual(made[0].root, made[1].root);
});

test('the new files are not files of the old tree, and no file is empty', () => {
  for (const item of vector.cases.filter(({ expected, tree }) => expected === 'VALID' && tree === 'records')) {
    const seen = new Set(treeOf(vector, item, BigInt(item.size)).files.keys());
    for (const { files } of item.forkFrom ? item.results.slice(0, 1) : item.results) for (const { path } of files) {
      assert.ok(!seen.has(path), `${item.id} ${path}`);
      seen.add(path);
      assert.ok((path.startsWith('tile/entries/') ? parseEntriesPath(path) : parseTilePath(path)).width > 0);
    }
  }
});

test('one part and three parts end in the same tree', () => {
  const [one, three] = [byID('in-one-part'), byID('in-three-parts')];
  assert.equal(last(three).rootHex, last(one).rootHex);
  // The partial files of the sizes between are extra.
  const files = new Map(three.results.flatMap(result => result.files).map(({ path, sha256 }) => [path, sha256]));
  for (const { path, sha256 } of last(one).files) assert.equal(files.get(path), sha256);
  assert.ok(files.size > last(one).files.length);
});

test('a file comes after the files that it refers to', () => {
  const { files } = last(byID('size-65535-plus-2'));
  assert.deepEqual(files.map(({ path }) => path), ['tile/entries/255', 'tile/entries/256.p/1', 'tile/0/255', 'tile/0/256.p/1', 'tile/1/000', 'tile/2/000.p/1']);
  for (const item of vector.cases) for (const { files } of item.results ?? []) {
    const levels = files.map(({ path }) => path.startsWith('tile/entries/') ? -1 : parseTilePath(path).level);
    assert.deepEqual(levels, levels.toSorted((a, b) => a - b));
  }
});

test('a repeated append gives the same files', () => {
  for (const id of ['repeated-after-a-part-was-written', 'repeated-after-all-was-written']) {
    const item = byID(id), { written, ...plain } = item;
    assert.deepEqual(runCase(vector, plain).outcome.results, item.results);
  }
});

const input = (size, count) => {
  const item = { tree: 'records' }, { root, files } = treeOf(vector, item, size);
  return { tree: { size, root }, entries: newEntries(vector, item, size, count), files: oldFiles(files, size) };
};

test('the result shares no bytes with the arguments', () => {
  for (const count of [0, 300]) {
    const { tree, entries, files } = input(300n, count), made = appendEntries(tree, entries, files), copy = structuredClone(made);
    for (const bytes of [tree.root, ...entries, ...files.values()]) bytes.fill(0);
    assert.deepEqual(structuredClone(made), copy);
    const again = input(300n, count), next = appendEntries(again.tree, again.entries, again.files);
    for (const bytes of [next.root, ...next.files.map(file => file.bytes)]) bytes.fill(0);
    assert.deepEqual(again, input(300n, count));
  }
});

test('the required files are the partial ones, and the list is a copy', () => {
  const { tiles, bundles } = requiredAppendFiles(65836n);
  assert.deepEqual([...tiles, ...bundles].map(({ path }) => path), ['tile/2/000.p/1', 'tile/1/001.p/1', 'tile/0/257.p/44', 'tile/entries/257.p/44']);
  assert.ok([...tiles, ...bundles].every(Object.isFrozen));
  assert.deepEqual(requiredAppendFiles(0n), { tiles: [], bundles: [] });
  assert.deepEqual(requiredAppendFiles(512n).bundles, []);
  for (const size of [-1n, 2n ** 64n, 5, undefined]) assert.throws(() => requiredAppendFiles(size), { code: 'TLOG_TILES_RANGE' });
});

test('wrong arguments fail the call', () => {
  const { tree, entries, files } = input(300n, 2), refused = (code, values, more = {}) => assert.throws(() => appendEntries(...values), { code, ...more });
  for (const value of [undefined, 'entries', new Set(entries), new Proxy(entries, {})]) refused('TLOG_TILES_INPUT', [tree, value, files]);
  for (const value of ['text', undefined, [1], new Uint16Array(2), new Proxy(Buffer.alloc(2), {})]) refused('TLOG_TILES_ENTRIES', [tree, [entries[0], value], files], { index: 301n });
  refused('TLOG_TILES_ENTRIES', [tree, Array(1), files], { index: 300n });
  for (const value of [undefined, Object.fromEntries(files), new Proxy(files, {})]) refused('TLOG_TILES_INPUT', [tree, entries, value]);
  for (const root of [undefined, tree.root.toString('hex'), tree.root.subarray(1)]) refused('TLOG_TILES_INPUT', [{ ...tree, root }, entries, files]);
  refused('TLOG_TILES_RANGE', [{ ...tree, size: 300 }, entries, files]);
});
