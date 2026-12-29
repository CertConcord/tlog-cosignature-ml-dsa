// Moves a C2SP tlog-proof file to a later checkpoint of the same log. The new file no longer
// needs the old log key if the new policy does not list that key.
// The caller supplies the checkpoint and the hash tiles.
// Nothing here opens a network connection, stores a file or signs.
import { types as utilTypes } from 'node:util';
import { computeSmallerRoot } from './checkpoint-follow.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';
import { copyBytes, inclusionProofFromTiles, parseTilePath, requiredTiles } from './tlog-tiles.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };

// Both checkpoints fail with the codes of the policy check, so `part` names the one.
function check(part, verify) {
  try { return verify(); } catch (error) { throw Object.assign(error, { part }); }
}

// Reads each tile once, one after the other, and copies it before the next one is asked
// for. The caller can therefore use one buffer for all tiles.
function tileReader(readTile) {
  const copies = new Map();
  let last = Promise.resolve();
  return path => {
    if (!copies.has(path)) copies.set(path, last = last.then(async () => {
      let given;
      try {
        given = readTile(path);
        // No code of a Proxy that `readTile` itself returns runs. This does not hold for a
        // value that a promise gives. `copyBytes` gives null for a value that is not a tile
        // of this length, and the check of the tiles then names the path.
        if (!utilTypes.isProxy(given) && !utilTypes.isUint8Array(given)) given = await given;
      } catch (cause) { throw failure('TLOG_PROOF_RENEWAL_TILE', { path, cause }); }
      return copyBytes(given, 32 * parseTilePath(path).width);
    }));
    return copies.get(path);
  };
}

// `proofFile` comes from parseTlogProof and must be valid under `policy`. `checkpoint` must be
// valid under `newPolicy`, and its tree must continue the old one. `maxAge` applies to the new
// checkpoint only. The result has the bytes of the new file and what each file proves.
export async function renewTlogProof(proofFile, leafHash, policy, { checkpoint, policy: newPolicy, at, maxFutureSkew = 30, maxAge, readTile } = {}) {
  requireValue(typeof readTile === 'function', 'TLOG_PROOF_RENEWAL_SETTINGS');
  // Everything that depends on the arguments is computed before the first tile is read.
  const leaf = copyBytes(leafHash, 32), newSettings = { at, maxFutureSkew, maxAge };
  const previous = check('previous', () => verifyTlogProof(proofFile, leaf, policy, { at, maxFutureSkew }));
  const next = check('renewed', () => verifyCheckpointPolicy(checkpoint, newPolicy, newSettings));
  const { index, unauthenticatedExtra, checkpoint: storedNote } = proofFile;
  // The format has no line for extra data of zero bytes.
  const extra = unauthenticatedExtra?.length ? Buffer.from(unauthenticatedExtra) : null;
  requireValue(next.origin === previous.origin, 'TLOG_PROOF_RENEWAL_ORIGIN');
  requireValue(next.size >= previous.size, 'TLOG_PROOF_RENEWAL_SIZE');
  const requireSame = (root, computedRoot, proof) => requireValue(root.equals(previous.root), 'TLOG_PROOF_RENEWAL_FORK',
    { evidence: { storedNote, receivedNote: checkpoint, computedRoot, proof } });

  const read = tileReader(path => readTile(path));
  if (next.size === previous.size) requireSame(next.root, null, []);
  else {
    const { oldRoot, proof } = await computeSmallerRoot(previous, next, read).catch(error => {
      throw error.code === 'CHECKPOINT_FOLLOW_TILE' ? error.cause : error;
    });
    requireSame(oldRoot, oldRoot, proof);
  }
  const tiles = new Map();
  for (const { path } of requiredTiles(next.size, index, index + 1n)) tiles.set(path, await read(path));
  const { proof } = inclusionProofFromTiles(next, index, tiles);
  const file = formatTlogProof({ index, proof, checkpoint, unauthenticatedExtra: extra });
  // The bytes that the caller gets are checked, not the parts they were made of.
  const renewed = verifyTlogProof(parseTlogProof(file), leaf, newPolicy, newSettings);
  return { file, previous, renewed };
}
