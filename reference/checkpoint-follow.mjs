// Compares a received checkpoint with the stored one of the same log and gives evidence
// when the log signed two inconsistent trees. The caller supplies the hash tiles.
// Nothing here opens a network connection, stores a checkpoint or signs.
import { createHash, verify } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { isSmallOrder, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { admittedPolicy, countedKinds, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { consistencyProofFromTiles, copyBytes, requiredTiles } from './tlog-tiles.mjs';
import { parseMonitorCheckpointEnvelope, validSubtreeProof } from './transport.mjs';

// A tree of at most 2^64 - 1 leaves has at most 64 levels above its leaves. A proof has at
// most one hash for each level and one for the last complete subtree of the smaller tree.
const maxProofHashes = 65;
const emptyHash = createHash('sha256').digest();
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };

// Policy failures that a note itself causes. They are reported and do not stop the
// comparison. The last two are the limits of the policy check, which are lower than those
// of a monitor checkpoint; a malformed note fails in readSigned.
const noteFailures = new Set(['TLOG_POLICY_LOG_SIGNATURE', 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED',
  'TLOG_POLICY_WITNESS_SIGNATURE', 'TLOG_POLICY_EMPTY_ROOT', 'TLOG_POLICY_QUORUM_NOT_MET',
  'CHECKPOINT_SIGNATURE_LIMIT', 'CHECKPOINT_ENCODING']);
// The exports other than compareCheckpoints and verifyInconsistency are for tlog-publish.mjs,
// tlog-proof-renewal.mjs, tlog-restore.mjs, witness-faults.mjs, witness-restore.mjs and
// witness-views.mjs only; they are not public entry points.
export function policyResult(note, policy, settings) {
  try { verifyCheckpointPolicy(note, policy, settings); return 'MET'; } catch (error) {
    if (!noteFailures.has(error?.code)) throw error;
    return error.code;
  }
}

// The size and root are signed whether or not the time is acceptable or the note has
// extension lines, so neither is looked at here. The time zero is never valid, and an
// Ed25519 signature is invalid if its R has small order. All keys here were admitted before.
export function lineVerifies({ origin, size, root, body }, signature, { name, algorithm, publicKey }) {
  if (algorithm === 'ed25519') return signature.length === 64 && !isSmallOrder(signature.subarray(0, 32)) &&
    verify(null, Buffer.from(body, 'utf8'), publicKey, signature);
  const mlDsa87 = algorithm === 'ml-dsa-87';
  if (signature.length !== 8 + (mlDsa87 ? 4627 : 2420)) return false;
  const timestamp = signature.readBigUInt64BE(0);
  return timestamp !== 0n && (mlDsa87 ? verifyCosignature : verifyMlDsa44Cosignature)(
    { name, origin, start: 0n, end: size, root, timestamp }, Buffer.from(signature.subarray(8)), publicKey);
}

// Reads a checkpoint within the limits of a monitor checkpoint, up to 65 lines.
export function readSigned(note, { logs }, which) {
  const checkpoint = parseMonitorCheckpointEnvelope(note);
  const signers = logs.map(({ key }) => key).filter(key => key.name === checkpoint.origin && checkpoint.signatures.some(line =>
    line.name === key.name && line.keyID.equals(key.keyID) && lineVerifies(checkpoint, line.signature, key)));
  requireValue(signers.length > 0, 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { note: which });
  const { origin, size, root } = checkpoint;
  return { origin, size, root: Buffer.from(root),
    logs: signers.map(key => ({ keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm })) };
}

function readPair(storedNote, receivedNote, admitted) {
  const stored = readSigned(storedNote, admitted, 'stored'), received = readSigned(receivedNote, admitted, 'received');
  requireValue(stored.origin === received.origin, 'CHECKPOINT_FOLLOW_ORIGIN');
  return { stored, received };
}

// The two signed statements alone show the fault: two roots for one size, or a tree of
// size zero whose root is not the hash of the empty tree.
export const isBrokenEmptyTree = ({ size, root }) => size === 0n && !root.equals(emptyHash);
export const needsNoProof = (a, b) => isBrokenEmptyTree(a) || isBrokenEmptyTree(b) ||
  (a.size === b.size && !a.root.equals(b.root));

// Returns the root at the smaller size and its proof, from the tiles of the larger tree.
// A tile that does not match the larger signed root throws.
export async function computeSmallerRoot(smaller, larger, readTile) {
  const paths = requiredTiles(larger.size, 0n, smaller.size).map(({ path }) => path);
  const data = await Promise.all(paths.map(async path => {
    try { return await readTile(path); } catch (cause) { throw failure('CHECKPOINT_FOLLOW_TILE', { path, cause }); }
  }));
  return consistencyProofFromTiles(larger, smaller.size, new Map(paths.map((path, index) => [path, data[index]])));
}

export async function compareCheckpoints(storedNote, receivedNote, policy, { at, maxFutureSkew = 30, maxAge, readTile } = {}) {
  const admitted = admittedPolicy(policy);
  requireValue(typeof readTile === 'function', 'CHECKPOINT_FOLLOW_SETTINGS');
  // Everything that depends on the arguments is computed before the first tile is read.
  const storedPolicy = policyResult(storedNote, policy, { at, maxFutureSkew });
  const receivedPolicy = policyResult(receivedNote, policy, { at, maxFutureSkew, maxAge });
  const { stored, received } = readPair(storedNote, receivedNote, admitted);
  const verdict = (result, evidence = null) => ({ result, stored: { ...stored, policy: storedPolicy, ...countedKinds(admitted) },
    received: { ...received, policy: receivedPolicy, ...countedKinds(admitted) }, evidence });
  const inconsistent = (computedRoot, proof) => verdict('INCONSISTENT', { storedNote, receivedNote, computedRoot, proof });

  if (needsNoProof(stored, received)) return inconsistent(null, []);
  if (stored.size === received.size) return verdict('SAME');
  const newer = received.size > stored.size;
  const [smaller, larger] = newer ? [stored, received] : [received, stored];
  if (smaller.size > 0n) {
    // A tile fault throws here and gives no verdict. The reader gets one argument.
    const { oldRoot, proof } = await computeSmallerRoot(smaller, larger, path => readTile(path));
    if (!oldRoot.equals(smaller.root)) return inconsistent(oldRoot, proof);
  }
  return verdict(newer ? 'NEWER' : 'OLDER');
}

export function readEvidence(evidence) {
  requireValue(evidence !== null && typeof evidence === 'object' && !utilTypes.isProxy(evidence), 'CHECKPOINT_FOLLOW_EVIDENCE');
  const { storedNote, receivedNote, computedRoot, proof } = evidence;
  requireValue(!utilTypes.isProxy(proof) && Array.isArray(proof), 'CHECKPOINT_FOLLOW_EVIDENCE');
  const proofLength = proof.length;
  requireValue(proofLength <= maxProofHashes, 'CHECKPOINT_FOLLOW_EVIDENCE');
  return { storedNote, receivedNote, computedRoot, proof, proofLength };
}

// A proof that fails shows nothing, because anyone can make one. The evidence is a proof
// that holds for a root the smaller checkpoint does not have.
export function requireInconsistency(stored, received, { computedRoot, proof, proofLength }) {
  if (needsNoProof(stored, received)) requireValue(computedRoot === null && proofLength === 0, 'CHECKPOINT_FOLLOW_EVIDENCE');
  else {
    const [smaller, larger] = stored.size < received.size ? [stored, received] : [received, stored];
    const root = copyBytes(computedRoot, 32);
    const hashes = [];
    for (let i = 0; i < proofLength; i++) {
      requireValue(Object.hasOwn(proof, i), 'CHECKPOINT_FOLLOW_EVIDENCE');
      hashes.push(copyBytes(proof[i], 32));
    }
    requireValue(smaller.size > 0n && smaller.size < larger.size && root && hashes.every(Boolean), 'CHECKPOINT_FOLLOW_EVIDENCE');
    requireValue(validSubtreeProof({ start: 0n, end: smaller.size, root, proof: hashes }, larger), 'CHECKPOINT_FOLLOW_EVIDENCE');
    requireValue(!root.equals(smaller.root), 'CHECKPOINT_FOLLOW_EVIDENCE');
  }
}

// Checks the evidence of an INCONSISTENT result without tiles, under the log keys of
// the reader's own policy.
export function verifyInconsistency(evidence, policy) {
  const admitted = admittedPolicy(policy);
  const inspected = readEvidence(evidence);
  const { stored, received } = readPair(inspected.storedNote, inspected.receivedNote, admitted);
  requireInconsistency(stored, received, inspected);
  return { stored, received };
}
