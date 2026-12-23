// Rebuilds the trees and tile files of vectors/tlog-tiles.json. Used by the
// vector builder and the Node test only.
import { createHash } from 'node:crypto';
import { leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';

const sha = (...parts) => createHash('sha256').update(Buffer.concat(parts.map(part => Buffer.from(part)))).digest();
const join = (left, right) => sha([1], left, right);
const levels = new Map();
const roots = new Map();

function recordEntry(prefix, level, index) {
  const key = `${prefix}/${level}/${index}`;
  if (!levels.has(key)) levels.set(key, level === 0 ? leafHash(Buffer.from(prefix + index, 'ascii'))
    : treeHash(Array.from({ length: 256 }, (_, i) => recordEntry(prefix, level - 1, index * 256 + i))));
  return levels.get(key);
}

const place = path => {
  const [, level, digits, width] = /^tile\/(\d+)\/([x0-9/]+)(?:\.p\/(\d+))?$/.exec(path);
  return { level: Number(level), index: BigInt(digits.replace(/[x/]/g, '')), width: Number(width ?? 256) };
};

// In a `records` tree every leaf is the hash of a numbered record. In a `chosen`
// tree each tile entry is the hash of its own coordinates, except where a listed
// full tile lies below it.
export function buildTree(vector, { tree, size, required }) {
  const set = new Map();
  const entry = tree === 'records' ? (level, index) => recordEntry(vector.recordPrefixAscii, level, Number(index))
    : (level, index) => set.get(`${level}/${index}`) ?? sha(`${vector.chosenPrefixAscii}${level}-${index}`);
  const hashes = (level, index, width) => Array.from({ length: width }, (_, i) => entry(level, index * 256n + BigInt(i)));
  const files = new Map();
  for (const path of [...required].sort((a, b) => place(a).level - place(b).level)) {
    const { level, index, width } = place(path), tile = hashes(level, index, width);
    if (width === 256) set.set(`${level + 1}/${index}`, treeHash(tile));
    files.set(path, Buffer.concat(tile));
  }
  if (tree === 'records') {
    if (!roots.has(size)) roots.set(size, treeHash(Array.from({ length: Number(size) }, (_, i) => entry(0, i))));
    return { root: roots.get(size), files };
  }
  // The root joins the partial tile of every level, from the right.
  let root;
  for (let level = 0; level < 8; level++) {
    const count = BigInt(size) >> BigInt(8 * level), width = Number(count & 255n), tile = hashes(level, count >> 8n, width);
    for (let bit = 0, end = width; bit < 8; bit++) if (width >> bit & 1) {
      const block = treeHash(tile.slice(end - (1 << bit), end));
      root = root ? join(block, root) : block;
      end -= 1 << bit;
    }
  }
  return { root, files };
}

export function changeFiles(vector, { root, files }, changes = []) {
  const flip = (bytes, at) => { const copy = Buffer.from(bytes); copy[at] ^= 1; return copy; };
  const changed = new Map(files);
  for (const change of changes) {
    if ('flip' in change) changed.set(change.flip, flip(changed.get(change.flip), change.at));
    if ('swap' in change) { const [a, b] = change.swap, first = changed.get(a); changed.set(a, changed.get(b)); changed.set(b, first); }
    if ('drop' in change) changed.delete(change.drop);
    if ('resize' in change) changed.set(change.resize, Buffer.concat([changed.get(change.resize), Buffer.alloc(64)]).subarray(0, change.bytes));
    if ('add' in change) changed.set(change.add, Buffer.alloc(change.bytes));
    if ('full' in change) {
      // Serve the full tile where the partial one was asked for.
      const { width } = place(change.full), path = change.full.replace(/\.p\/.*/, '');
      const rest = Array.from({ length: 256 - width }, (_, i) => sha(`${change.fill}${i}`));
      changed.set(path, Buffer.concat([changed.get(change.full), ...rest]));
      if (!change.keep) changed.delete(change.full);
    }
    if ('root' in change) root = flip(root, change.root);
  }
  return { root, files: changed };
}
