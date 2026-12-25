// Rebuilds the trees, hash tiles and entry bundles of vectors/tlog-entries.json.
// Used by that vector builder and Node test and by tlog-append-fixtures.mjs only.
import { createHash } from 'node:crypto';
import { leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';
import { formatEntriesPath, parseEntriesPath, parseTilePath } from './tlog-tiles.mjs';

const cache = new Map();

export const joinEntries = entries => Buffer.concat(entries.flatMap(entry => {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(entry.length);
  return [length, entry];
}));

// Entry i is the ASCII prefix and i, or a run of zero bytes if `zeroEntries` lists it.
export const record = (vector, zeroEntries, index) => zeroEntries[index] === undefined
  ? Buffer.from(vector.recordPrefixAscii + index, 'ascii') : Buffer.alloc(zeroEntries[index]);

// In a `records` tree every hash follows from the entries. In a `sparse` tree a hash
// above level 0 is the hash of its coordinates unless a listed full tile lies below it.
export function buildFiles(vector, { tree, size, zeroEntries = {}, tiles, bundles }) {
  const count = BigInt(size), listed = new Set(tiles), key = JSON.stringify(zeroEntries);
  const make = (level, index) => {
    if (level === 0) return leafHash(record(vector, zeroEntries, String(index)));
    if (tree === 'records' || listed.has(formatEntriesPath({ index }).replace('entries', level - 1)))
      return treeHash(tile(level - 1, index, 256));
    return createHash('sha256').update(`${vector.sparsePrefixAscii}${level}-${index}`).digest();
  };
  const entry = (level, index) => {
    if (tree !== 'records') return make(level, index);
    const name = `${key}/${level}/${index}`;
    if (!cache.has(name)) cache.set(name, make(level, index));
    return cache.get(name);
  };
  const tile = (level, index, width) => Array.from({ length: width }, (_, i) => entry(level, index * 256n + BigInt(i)));
  // The root joins the partial tile of every level, from the right.
  let root;
  for (let level = 0; level < 8; level++) {
    const width = Number((count >> BigInt(8 * level)) & 255n), hashes = tile(level, count >> BigInt(8 * level + 8), width);
    for (let bit = 0, end = width; bit < 8; bit++) if (width >> bit & 1) {
      const block = treeHash(hashes.slice(end - (1 << bit), end));
      root = root ? createHash('sha256').update(Buffer.concat([Buffer.from([1]), block, root])).digest() : block;
      end -= 1 << bit;
    }
  }
  const files = new Map();
  for (const path of tiles) {
    const { level, index, width } = parseTilePath(path);
    files.set(path, Buffer.concat(tile(level, index, width)));
  }
  for (const path of bundles) {
    const { index, width } = parseEntriesPath(path);
    files.set(path, joinEntries(Array.from({ length: width }, (_, i) => record(vector, zeroEntries, String(index * 256n + BigInt(i))))));
  }
  return { root: root ?? createHash('sha256').digest(), files };
}

function splitEntries(bytes) {
  const entries = [];
  for (let at = 0; at < bytes.length;) {
    const end = at + 2 + bytes.readUInt16BE(at);
    entries.push(bytes.subarray(at + 2, end));
    at = end;
  }
  return entries;
}

export function changeFiles({ root, files }, changes = []) {
  const changed = new Map(files);
  for (const change of changes) {
    const { file } = change, bytes = Buffer.from(changed.get(file) ?? Buffer.alloc(0));
    if ('flip' in change) { bytes[change.flip] ^= 1; changed.set(file, bytes); }
    if ('drop' in change) changed.delete(file);
    if ('copy' in change) changed.set(file, changed.get(change.copy));
    if ('cut' in change) changed.set(file, bytes.subarray(0, bytes.length - change.cut));
    if ('appendHex' in change) changed.set(file, Buffer.concat([bytes, Buffer.from(change.appendHex, 'hex')]));
    if ('swap' in change) {
      const entries = splitEntries(bytes), [a, b] = change.swap;
      [entries[a], entries[b]] = [entries[b], entries[a]];
      changed.set(file, joinEntries(entries));
    }
    if ('full' in change) {
      // Serve the full file, with `full` items, where the partial one was asked for.
      const [path, width] = file.split('.p/');
      const tail = Array.from({ length: change.full - Number(width) }, (_, i) => Buffer.from(change.fill + i, 'ascii'));
      changed.set(path, Buffer.concat([bytes, path.includes('entries') ? joinEntries(tail) : Buffer.concat(tail.map(leafHash))]));
      if (!change.keep) changed.delete(file);
    }
    if ('root' in change) { root = Buffer.from(root); root[change.root] ^= 1; }
  }
  return { root, files: changed };
}
