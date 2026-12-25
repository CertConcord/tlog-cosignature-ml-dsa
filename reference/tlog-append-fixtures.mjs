// Runs the cases of vectors/tlog-append.json. Used by the vector builder and the Node
// test only.
import { createHash } from 'node:crypto';
import { buildFiles, changeFiles, record } from './tlog-entries-fixtures.mjs';
import { appendEntries, requiredAppendFiles, requiredEntryFiles } from './tlog-tiles.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const paths = files => files.map(file => file.path);

// The files of a tree of `size` entries: all of them for a `records` tree, and those that
// an append continues for a `sparse` tree.
export function treeOf(vector, { tree, zeroEntries }, size) {
  const { tiles, bundles } = tree === 'records' ? requiredEntryFiles(size, 0n, size) : requiredAppendFiles(size);
  return buildFiles(vector, { tree, size, zeroEntries, tiles: paths(tiles), bundles: paths(bundles) });
}

export const newEntries = (vector, { zeroEntries = {} }, start, count, other = false) => Array.from({ length: count }, (_, i) =>
  record(other ? { recordPrefixAscii: vector.otherPrefixAscii } : vector, zeroEntries, String(start + BigInt(i))));

// The required files of a store, after the changes of the case.
export function oldFiles(files, size) {
  const { tiles, bundles } = requiredAppendFiles(size);
  return new Map([...tiles, ...bundles].map(({ path }) => [path, files.get(path)]));
}

// Appends each part of `append` to the result of the one before. If `written` is set, the
// first call is repeated after only so many of its files were stored. `forkFrom` starts
// each part at the old size, and the later parts have other entries.
export function runCase(vector, item) {
  const size = BigInt(item.size), store = new Map();
  let tree;
  try {
    const { root, files } = treeOf(vector, item, size);
    tree = { size, root };
    for (const [path, bytes] of files) store.set(path, bytes);
  } catch (error) { return { outcome: { expected: error.code }, store, trees: [] }; }
  const outcome = { oldRootHex: tree.root.toString('hex'), required: [...oldFiles(store, size).keys()], results: [] }, trees = [tree];
  const { changes = [], append, written, forkFrom = false } = item;
  try {
    for (const [i, count] of append.entries()) {
      const from = forkFrom ? trees[0] : tree, entries = newEntries(vector, item, from.size, count, forkFrom && i > 0);
      let { root } = from, files = oldFiles(store, from.size);
      if (i === 0) {
        ({ root, files } = changeFiles({ root, files }, changes.filter(change => !('rootOfSize' in change))));
        for (const { rootOfSize } of changes) if (rootOfSize !== undefined) root = treeOf(vector, item, BigInt(rootOfSize)).root;
      }
      let made = appendEntries({ size: from.size, root }, entries, files);
      if (written !== undefined) {
        for (const { path, bytes } of made.files.slice(0, written)) store.set(path, bytes);
        made = appendEntries({ size: from.size, root }, entries, oldFiles(store, from.size));
      }
      outcome.results.push({ size: String(made.size), rootHex: made.root.toString('hex'), files: made.files.map(({ path, bytes }) => ({ path, sha256: sha(bytes) })) });
      if (!forkFrom) for (const { path, bytes } of made.files) store.set(path, bytes);
      trees.push(tree = made);
    }
    outcome.expected = 'VALID';
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    delete outcome.results;
    Object.assign(outcome, { expected: error.code, ...(error.path && { errorPath: error.path }), ...(error.index !== undefined && { errorIndex: String(error.index) }) });
  }
  return { outcome, store, trees };
}
