// Runs the cases of vectors/checkpoint-follow.json. Used by the vector builder and the
// Node test only.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { parseTilePath } from './tlog-tiles.mjs';

export const sha = value => createHash('sha256').update(value).digest('hex');
export const sourcePaths = ['vectors/key-rotation.json', 'vectors/tlog-policy.json'];
const [rotation, policies] = sourcePaths.map(path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url))));
export const storedCheckpoints = { one: rotation.checkpoints.one };
export const outcomeFields = ['expected', 'note', 'path', 'tileReads', 'storedResult', 'receivedResult', 'evidence'];
const join = (left, right) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), left, right])).digest();

// `records`: entry i is the prefix and i, or the text that `changed` lists for i.
// `equal`: all entries are the prefix, so a complete subtree of height h has one hash.
export function buildTree(prefix, { kind, size, changed = {} }) {
  const count = BigInt(size), cache = new Map(), same = [leafHash(Buffer.from(prefix, 'ascii'))];
  for (let height = 1; height < 64; height++) same.push(join(same[height - 1], same[height - 1]));
  const entry = (level, index) => {
    if (kind === 'equal') return same[8 * level];
    const place = `${level}/${index}`;
    if (!cache.has(place)) cache.set(place, level === 0 ? leafHash(Buffer.from(changed[index] ?? prefix + index, 'ascii'))
      : treeHash(tile(level - 1, index, 256)));
    return cache.get(place);
  };
  const tile = (level, index, width) => Array.from({ length: width }, (_, i) => entry(level, index * 256n + BigInt(i)));
  // The root joins the partial tile of every level, from the right.
  let root;
  for (let level = 0; level < 8; level++) {
    const width = Number((count >> BigInt(8 * level)) & 255n), hashes = tile(level, count >> BigInt(8 * level + 8), width);
    for (let bit = 0, end = width; bit < 8; bit++) if (width >> bit & 1) {
      const block = treeHash(hashes.slice(end - (1 << bit), end));
      root = root ? join(block, root) : block;
      end -= 1 << bit;
    }
  }
  return { root: root ?? createHash('sha256').digest(), read: path => { const { level, index, width } = parseTilePath(path); return Buffer.concat(tile(level, index, width)); } };
}
const trees = new Map();
export function treeOf(vector, checkpoint) {
  const { tree } = vector.checkpoints[checkpoint];
  const key = JSON.stringify(tree);
  if (!trees.has(key)) trees.set(key, buildTree(vector.recordPrefixAscii, tree));
  return trees.get(key);
}

const checkpointOf = (vector, id) => vector.checkpoints[id] ?? storedCheckpoints[id];
export function noteOf(vector, { checkpoint, lines }) {
  const { origin, size, rootHex, extension } = checkpointOf(vector, checkpoint);
  const line = id => vector.lines[id]?.text ?? rotation.lines[id]?.text ?? policies.lines[id];
  return `${origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n${extension ? extension + '\n' : ''}\n${lines.map(line).join('')}`;
}
export const policyOf = (vector, lines, counting) => parseTlogPolicy(Buffer.from(lines.map(line => line.replace(/<([a-z0-9-]+)>/g, (_, id) =>
  vector.keys[id] ? verifierKey(vector.keys[id]) : rotation.keys[id] ? verifierKey(rotation.keys[id]) : policies.vkeys[id]) + '\n').join('')), counting);

const code = error => { if (typeof error.code !== 'string') throw error; return { expected: error.code, ...(error.note && { note: error.note }), ...(error.path && { path: error.path }) }; };
const flip = (bytes, at) => { const copy = Buffer.from(bytes); copy[at] ^= 1; return copy; };

export async function compareCase(vector, item) {
  const tileReads = [], sizeOf = ({ checkpoint }) => BigInt(checkpointOf(vector, checkpoint).size);
  const larger = sizeOf(item.stored) > sizeOf(item.received) ? item.stored : item.received;
  const readTile = async path => {
    tileReads.push(path);
    const change = item.tile;
    if (change?.fails === path) throw new Error('tile store');
    if (change?.absent === path) return undefined;
    const bytes = treeOf(vector, change?.from ?? larger.checkpoint).read(path);
    return change?.flip === path ? flip(bytes, 0) : change?.cut === path ? bytes.subarray(32) : bytes;
  };
  const settings = { at: vector.at, ...(item.maxAge !== undefined && { maxAge: item.maxAge }), readTile };
  try {
    const { result, stored, received, evidence } = await compareCheckpoints(noteOf(vector, item.stored), noteOf(vector, item.received), policyOf(vector, item.policy), settings);
    const side = ({ policy, logs }) => ({ policy, logs });
    return { value: evidence, outcome: { expected: result, tileReads, storedResult: side(stored), receivedResult: side(received),
      ...(evidence && { evidence: { computedRootHex: evidence.computedRoot?.toString('hex') ?? null, proof: evidence.proof.map(hash => hash.toString('hex')) } }) } };
  } catch (error) { return { outcome: { ...code(error), tileReads } }; }
}

// An evidence case names two notes, a computed root and a proof that are stored as they are.
export function evidenceCase(vector, item) {
  try {
    const { computedRootHex, proof } = item.evidence;
    const { stored, received } = verifyInconsistency({ storedNote: noteOf(vector, item.stored), receivedNote: noteOf(vector, item.received),
      computedRoot: computedRootHex === null ? null : Buffer.from(computedRootHex, 'hex'), proof: proof.map(hash => Buffer.from(hash, 'hex')) }, policyOf(vector, item.policy));
    return { expected: 'VALID', storedLogs: stored.logs, receivedLogs: received.logs };
  } catch (error) { return code(error); }
}
