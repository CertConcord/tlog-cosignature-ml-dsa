// Runs the cases of vectors/tlog-proof-renewal.json. Used by the vector builder and the
// Node test only.
import { buildTree, noteOf, policyOf, sha, storedCheckpoints, treeOf } from './checkpoint-follow-fixtures.mjs';
import { formatTlogProof, parseTlogProof, tlogLeafHash } from './tlog-proof.mjs';
import { renewTlogProof } from './tlog-proof-renewal.mjs';
import { inclusionProofFromTiles, requiredTiles } from './tlog-tiles.mjs';

export { noteOf, policyOf, sha };
// The entry that the stored ML-DSA-44 and Ed25519 lines are for is the only one of its tree.
const oneEntry = { kind: 'records', size: '1', changed: { 0: 'extension-leaf' } };
const oneTree = buildTree('', oneEntry);
export const describe = (vector, id) => id === 'one' ? { ...storedCheckpoints.one, tree: oneEntry } : vector.checkpoints[id];
export const treeFor = (vector, id) => id === 'one' ? oneTree : treeOf(vector, id);

export function entryOf(vector, id, index) {
  const { tree } = describe(vector, id);
  return Buffer.from(tree.kind === 'equal' ? vector.recordPrefixAscii : tree.changed?.[index] ?? vector.recordPrefixAscii + index, 'ascii');
}
export function inclusionProof(vector, id, index) {
  const { root, read } = treeFor(vector, id), size = BigInt(describe(vector, id).size);
  return inclusionProofFromTiles({ size, root }, index, new Map(requiredTiles(size, index, index + 1n).map(({ path }) => [path, read(path)]))).proof;
}

// The file before the renewal. `extra` of zero bytes is written here, since formatTlogProof
// refuses it. `damaged` changes the first hash of the proof.
export function oldFile(vector, { index, extraHex, damaged, ...side }) {
  const proof = inclusionProof(vector, side.checkpoint, BigInt(index));
  if (damaged) proof[0][0] ^= 1;
  const bytes = formatTlogProof({ index: BigInt(index), proof, checkpoint: noteOf(vector, side), unauthenticatedExtra: extraHex ? Buffer.from(extraHex, 'hex') : null });
  return extraHex === '' ? Buffer.from(bytes.toString('utf8').replace('\nindex ', '\nextra \nindex '), 'utf8') : bytes;
}

const summary = ({ size, logs, witnesses }) => ({ size: String(size), logs: logs.map(({ keyName, algorithm }) => ({ keyName, algorithm })),
  witnesses: witnesses.map(({ keyName, timestamp }) => ({ keyName, timestamp: String(timestamp) })) });

export async function renewCase(vector, item) {
  const { old, next, tile = {} } = item, tileReads = [], shared = Buffer.alloc(8192), bytes = oldFile(vector, old);
  const readTile = async path => {
    tileReads.push(path);
    if (tile.fails === path) throw new Error('tile store');
    if (tile.absent === path) return undefined;
    const given = treeFor(vector, tile.from ?? next.checkpoint).read(path);
    if (tile.flip === path) given[given.length - 1] ^= 1;
    if (tile.cut === path) return given.subarray(1);
    if (!item.oneBuffer) return given;
    given.copy(shared.fill(0));
    return shared.subarray(0, given.length);
  };
  const leaf = tlogLeafHash(item.leafEntry === undefined ? entryOf(vector, old.checkpoint, old.index) : Buffer.from(item.leafEntry, 'ascii'));
  const settings = { checkpoint: noteOf(vector, next), policy: policyOf(vector, item.newPolicy), at: vector.at, readTile, ...(item.maxAge !== undefined && { maxAge: item.maxAge }) };
  const oldFileSha256 = sha(bytes);
  try {
    const value = await renewTlogProof(parseTlogProof(bytes), leaf, policyOf(vector, item.policy), settings);
    return { value, outcome: { expected: 'RENEWED', oldFileSha256, tileReads, fileSha256: sha(value.file), previous: summary(value.previous), renewed: summary(value.renewed) } };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    const { code, part, path, evidence } = error;
    return { error, outcome: { expected: code, ...(part && { part }), ...(path && { path }), oldFileSha256, tileReads,
      ...(evidence && { evidence: { storedSha256: sha(evidence.storedNote), receivedSha256: sha(evidence.receivedNote),
        computedRootHex: evidence.computedRoot?.toString('hex') ?? null, proof: evidence.proof.map(hash => hash.toString('hex')) } }) } };
  }
}
