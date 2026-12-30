// Runs the cases of vectors/tlog-publish-consistency.json: publishCheckpoint with the hash tiles
// of the new tree. Used by the vector builder and the Node test only.
import { noteOf, policyOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { publishForCase } from './superseded-fixtures.mjs';

const flip = bytes => { const copy = Buffer.from(bytes); copy[0] ^= 1; return copy; };
export const textOf = (vector, side) => side === null ? null : noteOf(vector, side);

// `buffer` says what the caller does with the bytes that it gave: `reused` puts every tile
// in one buffer, and `cleared` clears each one directly after the reader has returned.
function readerOf(vector, { note, tile = {}, buffer }, tileReads) {
  const shared = Buffer.alloc(256 * 32);
  return path => {
    tileReads.push(path);
    if (tile.fails === path) throw Object.assign(new Error('tile store'), { code: 'STORE' });
    if (tile.absent === path) return null;
    let bytes = tile.full === path ? treeOf(vector, tile.of).read(path.slice(0, path.indexOf('.p/'))) : treeOf(vector, tile.from ?? note.checkpoint).read(path);
    if (tile.flip === path) bytes = flip(bytes);
    if (tile.cut === path) bytes = bytes.subarray(1);
    if (buffer === 'reused') { shared.fill(0); bytes.copy(shared); return shared.subarray(0, bytes.length); }
    if (buffer === 'cleared') queueMicrotask(() => bytes.fill(0));
    return bytes;
  };
}

// `times` are the answers of the clock, the last one for all later calls. Each note of `lost`
// is written by someone else at the next call of `replace`, which then returns false.
export async function runCase(vector, item) {
  const policy = policyOf(vector, item.policy), tileReads = [], storeCalls = [], times = item.times ?? [vector.at], lost = [...item.lost ?? []];
  const received = textOf(vector, item.note);
  let stored = textOf(vector, item.stored), clockReads = 0;
  const store = {
    async read() { storeCalls.push('read'); return stored; },
    async replace(previous, next) {
      storeCalls.push('replace');
      if (previous !== stored) throw new Error('replace has another previous text');
      if (lost.length > 0) { stored = textOf(vector, lost.shift()); return false; }
      stored = next;
      return true;
    },
  };
  const settings = { clock: () => times[Math.min(clockReads++, times.length - 1)], ...(!item.withoutTiles && { readTile: readerOf(vector, item, tileReads) }) };
  let answer, evidence = null, comparedWithStored;
  try {
    const { checkpoint, published, quorumMet, comparedWithStored: compared } = await publishForCase(item.id, received, policy, settings, store);
    if (checkpoint !== stored) throw new Error('the result is not the stored text');
    comparedWithStored = compared;
    answer = { expected: `${published ? 'PUBLISHED' : 'KEPT'}_${quorumMet ? 'MET' : 'UNMET'}` };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    const { code, fault, path, ...rest } = error;
    // A member without a value is not given.
    if (error.message !== code || Object.values(error).includes(undefined) || Object.keys(rest).some(name => name !== 'evidence')) throw new Error('error with other content');
    evidence = rest.evidence ?? null;
    answer = { expected: code, ...(fault !== undefined && { fault }), ...(path !== undefined && { path }) };
  }
  const outcome = { ...answer, tileReads, clockReads, storeCalls, finalSha256: stored === null ? null : sha(stored),
    ...(evidence && { evidence: { storedSha256: sha(evidence.storedNote), receivedSha256: sha(evidence.receivedNote),
      computedRootHex: evidence.computedRoot?.toString('hex') ?? null, proof: evidence.proof.map(hash => hash.toString('hex')) } }) };
  return { outcome, evidence, policy, received, comparedWithStored };
}
export const outcomeFields = ['expected', 'fault', 'path', 'tileReads', 'clockReads', 'storeCalls', 'finalSha256', 'evidence'];
