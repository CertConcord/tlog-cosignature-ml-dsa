import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { verifyConsistency } from './consistency.mjs';
import { buildTree, changeFiles } from './tlog-tiles-fixtures.mjs';
import { consistencyProofFromTiles, formatTilePath, inclusionProofFromTiles, parseTilePath, requiredTiles, subtreeProofFromTiles } from './tlog-tiles.mjs';
import { formatTlogProof, parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';
import { proofBytes } from './tlog-proof-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { encodeSubtreeRequest } from './transport.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = load('tlog-tiles');
const hex = value => Buffer.from(value, 'hex');
const sha = value => createHash('sha256').update(value).digest('hex');
const byID = id => vector.cases.find(item => item.id === 'tlog-tiles-' + id);
const setup = item => {
  const [size, start, end] = [item.size, item.start, item.end].map(BigInt);
  const required = requiredTiles(size, start, end).map(tile => tile.path);
  return { size, start, end, required, ...buildTree(vector, { ...item, required }) };
};
const hashesOf = proof => proof.map(hash => hash.toString('hex'));

for (const item of vector.cases) test(item.id, () => {
  if (item.kind === 'path') {
    if (item.expected !== 'VALID') return assert.throws(() => parseTilePath(item.path), { code: item.expected });
    const tile = parseTilePath(item.path);
    assert.deepEqual({ ...tile, index: String(tile.index) }, item.tile);
    return assert.equal(formatTilePath(tile), item.path);
  }
  if (item.expected === 'TLOG_TILES_RANGE') {
    const range = [item.size, item.start, item.end].map(BigInt);
    assert.throws(() => requiredTiles(...range), { code: item.expected });
    return assert.throws(() => subtreeProofFromTiles({ size: range[0], root: Buffer.alloc(32) }, range[1], range[2], new Map()), { code: item.expected });
  }
  const built = setup(item), { size, start, end } = built;
  assert.deepEqual(built.required.map(path => ({ path, sha256: sha(built.files.get(path)) })), item.required);
  assert.equal(built.root.toString('hex'), item.rootHex);
  const { root, files } = changeFiles(vector, built, item.changes);
  let result;
  try { result = subtreeProofFromTiles({ size, root }, start, end, files); } catch (error) {
    assert.equal(error.code, item.expected);
    return assert.equal(error.path, item.errorPath);
  }
  assert.equal(item.expected, 'VALID');
  assert.deepEqual({ rootHex: result.root.toString('hex'), proofHex: hashesOf(result.proof) }, item.result);
  if (end === start + 1n) {
    const { index, leafHash, proof } = inclusionProofFromTiles({ size, root }, start, files);
    assert.deepEqual([index, leafHash, proof], [start, result.root, result.proof]);
  }
  if (start === 0n) {
    const { oldSize, oldRoot, proof } = consistencyProofFromTiles({ size, root }, end, files);
    assert.deepEqual([oldSize, oldRoot, proof], [end, result.root, result.proof]);
    assert.equal(verifyConsistency(end, size, oldRoot, root, proof), proof.length <= 63);
  }
});

test('the hashes after the width of a partial tile change nothing', () => {
  const [plain, a, b] = ['records-size-70000-index-0', 'full-for-partial-tail-a', 'full-for-partial-tail-b'].map(byID);
  assert.deepEqual(a.result, plain.result);
  assert.deepEqual(b.result, plain.result);
});

test('the specification example of 70000 entries', () => {
  const paths = requiredTiles(70000n, 0n, 1n).map(tile => tile.path);
  assert.deepEqual(paths, ['tile/2/000.p/1', 'tile/1/001.p/17', 'tile/0/273.p/112', 'tile/1/000', 'tile/0/000']);
});

test('an old size never asks for its own partial tiles', () => {
  for (const [size, old] of [[70000n, 300n], [70000n, 65537n], [513n, 257n]])
    for (const { level, index, width } of requiredTiles(size, 0n, old)) {
      const left = (size >> BigInt(8 * level)) - index * 256n;
      assert.equal(width, left < 256n ? Number(left) : 256);
    }
});

test('a proof from tiles completes an existing tlog-proof file', () => {
  const proofs = load('tlog-proof');
  const cases = proofs.cases.filter(item => /^tlog-proof-size-\d-index-\d$/.test(item.id));
  assert.equal(cases.length, 29);
  for (const item of cases) {
    const file = parseTlogProof(proofBytes(proofs, item)), lines = file.checkpoint.split('\n');
    const tree = { size: BigInt(lines[1]), root: Buffer.from(lines[2], 'base64') };
    const leaves = Array.from({ length: Number(tree.size) }, (_, i) => hex(proofs.cases.find(other => other.id === `tlog-proof-size-8-index-${i}`).leafHashHex));
    const files = tree.size === 1n ? new Map() : new Map([[`tile/0/000.p/${tree.size}`, Buffer.concat(leaves)]]);
    const { index, leafHash, proof } = inclusionProofFromTiles(tree, file.index, files);
    const bytes = formatTlogProof({ index, proof, checkpoint: file.checkpoint });
    assert.deepEqual(bytes, proofBytes(proofs, item));
    const policy = parseTlogPolicy(Buffer.from(proofs.policies[item.policy]));
    assert.equal(verifyTlogProof(parseTlogProof(bytes), leafHash, policy, item.settings).index, index);
  }
});

test('a proof longer than a request admits is returned and refused by the request', () => {
  const item = byID('chosen-size-2-63-plus-1-first-index'), built = setup(item);
  const { start, end, root, proof } = subtreeProofFromTiles(built, built.start, built.end, built.files);
  assert.equal(proof.length, 64);
  const checkpoint = `log.example\n${built.size}\n${built.root.toString('base64')}\n\n\u2014 witness.example ${Buffer.alloc(80).toString('base64')}\n`;
  assert.throws(() => encodeSubtreeRequest({ start, end, root, proof, checkpoint }), { code: 'SUBTREE_REQUEST' });
  assert.equal(byID('chosen-size-2-62-plus-1-old-3').result.proofHex.length, 64);
});

test('inputs are exact and copied', () => {
  const item = byID('records-size-257-index-0'), built = setup(item);
  const { size, root, files } = built, tree = { size, root }, leaf = built.required.at(-1);
  for (const value of [undefined, {}, [...files], new Proxy(files, {}), Object.create(Map.prototype)])
    assert.throws(() => inclusionProofFromTiles(tree, 0n, value), { code: 'TLOG_TILES_INPUT' });
  for (const value of [undefined, root.toString('hex'), root.subarray(1), new Proxy(root, {})])
    assert.throws(() => inclusionProofFromTiles({ size, root: value }, 0n, files), { code: 'TLOG_TILES_INPUT' });
  for (const value of [undefined, files.get(leaf).toString('hex'), new Proxy(files.get(leaf), {}), new Uint16Array(4096)])
    assert.throws(() => inclusionProofFromTiles(tree, 0n, new Map(files).set(leaf, value)), { code: 'TLOG_TILES_LENGTH', path: leaf });
  for (const value of [0, -1n, size, '0']) assert.throws(() => inclusionProofFromTiles(tree, value, files), { code: 'TLOG_TILES_RANGE' });
  for (const value of [0, -1n, size + 1n]) assert.throws(() => consistencyProofFromTiles(tree, value, files), { code: 'TLOG_TILES_RANGE' });
  assert.throws(() => inclusionProofFromTiles({ size: 257, root }, 0n, files), { code: 'TLOG_TILES_RANGE' });
  for (const tile of [{ level: 0.5, index: 0n }, { level: 64, index: 0n }, { level: 0, index: 0 }, { level: 0, index: -1n }, { level: 0, index: 2n ** 56n }, { level: 0, index: 0n, width: 0 }, { level: 0, index: 0n, width: 257 }])
    assert.throws(() => formatTilePath(tile), { code: 'TLOG_TILES_PATH' });
  assert.throws(() => parseTilePath(null), { code: 'TLOG_TILES_PATH' });
  const before = inclusionProofFromTiles(tree, 0n, files), copy = hashesOf(before.proof);
  for (const bytes of files.values()) bytes.fill(0);
  assert.deepEqual(hashesOf(before.proof), copy);
});
