// Runs the cases of vectors/fork-proof-limit.json. A case has one call and its input. The calls
// that are not here are those of names-and-comparisons-fixtures.mjs. Used by the vector builder
// and the Node test only.
import { isDeepStrictEqual } from 'node:util';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { buildTree } from './checkpoint-follow-fixtures.mjs';
import { compareCheckpoints, readEvidence, verifyInconsistency } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, selectMlDsa87Key, subtreeInput } from './extension.mjs';
import { processSignSubtree } from './http.mjs';
import * as calls from './names-and-comparisons-fixtures.mjs';
import { verifySubtreeSignatures } from './subtree-collect.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseVerifierKey } from './tlog-policy.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { assertCheckpointLogSignature, encodeSubtreeRequest, verifySubtreeRequest } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { witnessFaults } from './witness-faults.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

export const { source, sourceVectors } = calls;
const { coded, keyOf, linesOf, noTile, noteOf, policyOf, replyOf, storedSignature, treeOf, withServer } = calls;
const hex = text => Buffer.from(text, 'hex');
const flip = (bytes, index) => { const copy = Buffer.from(bytes); copy[index] ^= 1; return copy; };
const partsOf = line => { const [, name, payload] = line.trimEnd().split(' '), bytes = Buffer.from(payload, 'base64'); return { name, keyID: bytes.subarray(0, 4) }; };

// The tree of a checkpoint whose entries are all the same. Only its tiles are needed.
export const equalTree = (vector, checkpoint) => buildTree(vector.entryAscii, { kind: 'equal', size: vector.checkpoints[checkpoint].size });
const attempt = run => { try { return run(); } catch (error) { return error.code ?? error.name; } };
const faultsOf = result => result.witnesses.map(({ faults }) => faults);

// Each producer gets the smaller and the larger checkpoint and the tiles of the larger tree.
const producers = {
  compare: async ({ vector, smaller, larger, policy, readTile }) => {
    const { result, evidence } = await compareCheckpoints(smaller, larger, policy, { at: vector.at, readTile });
    return { result, list: [evidence] };
  },
  'compare-older': async ({ vector, smaller, larger, policy, readTile }) => {
    const { result, evidence } = await compareCheckpoints(larger, smaller, policy, { at: vector.at, readTile });
    return { result, list: [evidence] };
  },
  views: ({ vector, smaller, larger, policy, readTile }) => withServer([{ body: larger }], async url => {
    const { result, evidence } = await compareWitnessViews(smaller, policy, { prefixes: new Map([['a', url]]), clock: () => vector.at, readTile, signal: new AbortController().signal });
    return { result, list: evidence.map(item => item.evidence) };
  }),
  'witness-restore': async ({ vector, smaller, larger, readTile }) => {
    const { result, conflicts } = await checkWitnessState(null, [smaller, larger], { ...keyOf(vector, 'witness'), logKeys: () => [keyOf(vector, 'log')] }, { readTile });
    return { result, list: conflicts.map(({ evidence }) => evidence) };
  },
  'log-restore': async ({ smaller, larger, policy, readTile }) => {
    const { result, conflicts } = await checkLogState(null, [smaller, larger], policy, { readFile: readTile });
    return { result, list: conflicts.map(({ evidence }) => evidence) };
  },
};

// The stored proof that this evidence has, with the two notes in either order.
function proofName(vector, evidence, notes) {
  if (!isDeepStrictEqual([evidence.storedNote, evidence.receivedNote].sort(), [...notes].sort())) return 'other notes';
  const same = ({ computedRootHex, proof }) => computedRootHex === evidence.computedRoot.toString('hex') && isDeepStrictEqual(proof, evidence.proof.map(hash => hash.toString('hex')));
  return Object.keys(vector.proofs).find(name => same(vector.proofs[name])) ?? 'other proof';
}

// `edit` adds a copy of the last hash, drops the hash at an index or changes the last bit of one.
function hashesOf(vector, { proofOf, edit = {} }) {
  const hashes = vector.proofs[proofOf].proof.map(hex);
  if (edit.addCopy) hashes.push(hashes.at(-1));
  if (edit.drop !== undefined) hashes.splice(edit.drop, 1);
  if (edit.change !== undefined) hashes[edit.change] = flip(hashes[edit.change], 31);
  return hashes;
}
// Checks evidence whose proof counts the reads of its elements.
const evidenceCall = run => (vector, item) => {
  let elementReads = 0;
  const proof = [];
  for (const [index, hash] of hashesOf(vector, item).entries()) Object.defineProperty(proof, index, { enumerable: true, get() { elementReads++; return hash; } });
  const evidence = { storedNote: noteOf(vector, item.stored), receivedNote: noteOf(vector, item.received), computedRoot: hex(vector.proofs[item.proofOf].computedRootHex), proof };
  return coded(() => run(evidence, policyOf(vector, item.policy)), () => ({ elementReads }));
};

const runners = {
  async fork(vector, item) {
    const smaller = noteOf(vector, item.smaller), larger = noteOf(vector, item.larger), policy = policyOf(vector, item.policy), tree = equalTree(vector, item.larger.checkpoint);
    const { result, list } = await producers[item.producer]({ vector, smaller, larger, policy, readTile: path => tree.read(path) });
    const found = list.filter(Boolean);
    if (found.length === 0) return { expected: result };
    if (found.length > 1) throw new Error('more than one conflict');
    const [evidence] = found;
    return { expected: result, evidenceOf: proofName(vector, evidence, [smaller, larger]), hashes: evidence.proof.length, readEvidence: attempt(() => readEvidence(evidence) && 'RETURNED'),
      verifyInconsistency: attempt(() => verifyInconsistency(evidence, policy) && 'HOLDS'), witnessFaults: attempt(() => faultsOf(witnessFaults(evidence, policy))) };
  },
  readEvidence: evidenceCall(evidence => ({ expected: readEvidence(evidence).proof === evidence.proof ? 'RETURNED' : 'OTHER' })),
  verifyInconsistency: evidenceCall((evidence, policy) => { verifyInconsistency(evidence, policy); return { expected: 'HOLDS' }; }),
  witnessFaults: evidenceCall((evidence, policy) => ({ expected: 'DONE', faults: faultsOf(witnessFaults(evidence, policy)) })),
  // The notes have no evidence.
  witnessFaultsOfNotes: (vector, item) => coded(() => ({ expected: 'DONE', faults: faultsOf(witnessFaults({ storedNote: noteOf(vector, item.stored), receivedNote: noteOf(vector, item.received),
    computedRoot: null, proof: [] }, policyOf(vector, item.policy))) })),
  // As the call of names-and-comparisons-fixtures.mjs, with the result of each witness.
  collectWitnessLines: (vector, item) => withServer(replyOf(vector, item), url => coded(async () => {
    const { quorumMet, note, witnesses } = await collectWitnessLines(noteOf(vector, item), policyOf(vector, item.policy, url), { clock: () => vector.at, ...(item.keepLines && { keepLines: true }),
      readTile: noTile, signal: new AbortController().signal });
    return { expected: quorumMet ? 'QUORUM_MET' : 'QUORUM_NOT_MET', noteLines: linesOf(vector, note), witnesses: witnesses.map(({ result }) => result) };
  })),
  // The witness changes its key and signs with both.
  addWithPreviousKey(vector, item, signature) {
    let signerCalls = 0;
    const signer = id => ({ publicKey: keyOf(vector, id).publicKey, sign: input => { signerCalls++; return signature(id, input); } });
    return coded(() => {
      const { status, body } = processAddCheckpoint(`old 0\n\n${noteOf(vector, item)}`, { ...keyOf(vector, item.witness), ...signer(item.witness), previousKey: signer(item.previous), at: vector.at,
        logKeys: () => [keyOf(vector, item.logKey)], latest: () => ({ size: 0n, timestamp: 0n }) });
      return { expected: `HTTP_${status}`, lines: body.split('\n').length - 1 };
    }, () => ({ signerCalls }));
  },
  signSubtreeWithPreviousKey(vector, item, signature) {
    let used = null;
    const signer = id => ({ publicKey: keyOf(vector, id).publicKey, sign: input => { used = id; return signature(id, input); } });
    return coded(() => ({ expected: `HTTP_${processSignSubtree(requestOf(vector, item), { ...keyOf(vector, item.witness), ...signer(item.witness), previousKey: signer(item.previous), at: vector.at,
      originKnown: () => true }).status}` }), () => ({ signer: used }));
  },
  verifySubtreeRequest: (vector, item) => coded(() => {
    verifySubtreeRequest(requestOf(vector, item), { ...keyOf(vector, item.witness), at: vector.at });
    return { expected: 'VALID' };
  }),
  // The log changes its key and signs with both.
  appendWithPreviousKey(vector, item, signature) {
    const { origin, size, rootHex, entries } = vector.checkpoints[item.checkpoint], files = treeOf(entries.map(entry => Buffer.from(entry))).files;
    const signer = id => ({ publicKey: keyOf(vector, id).publicKey, sign: input => signature(id, input) });
    let state = { size: BigInt(size), root: hex(rootHex), files: [] };
    const store = { read: () => state, replace: (previous, next) => { state = next; return true; }, readFile: path => files.get(path) ?? null,
      writeFile: (path, bytes) => { files.set(path, bytes); return true; }, publish: () => true };
    return coded(async () => {
      const { size: newSize, published, checkpoint } = await commitAppend(item.entries.map(entry => Buffer.from(entry)),
        { origin, ...signer(item.logKey), previousKey: signer(item.previous), clock: () => vector.at }, store);
      return { expected: 'DONE', size: newSize.toString(), published, lines: checkpoint.split('\n\n')[1].trimEnd().split('\n').length };
    });
  },
  selectMlDsa87Key: (vector, item) => coded(() => {
    const { name, publicKey } = keyOf(vector, 'witness');
    selectMlDsa87Key(name, flip(mlDsa87KeyID(name, publicKey), item.idByte), [{ name, publicKey }]);
    return { expected: 'SELECTED' };
  }),
  parseVerifierKey: (vector, item) => coded(() => {
    const [name, id, ...key] = source.vkeys[item.key].split('+');
    parseVerifierKey([name, flip(hex(id), item.idByte).toString('hex'), ...key].join('+'), 'witness');
    return { expected: 'VALID' };
  }),
  assertCheckpointLogSignature: (vector, item) => coded(() => {
    const { name, keyID } = partsOf(calls.lineOf(vector, item.asked));
    assertCheckpointLogSignature(noteOf(vector, item), { name, keyID });
    return { expected: 'PRESENT' };
  }),
  // The second signature is that of the first under a key ID that the policy does not list.
  verifySubtreeSignatures: (vector, item, signature) => coded(() => {
    const { name, publicKey } = keyOf(vector, 'witness'), keyID = mlDsa87KeyID(name, publicKey), { origin, rootHex } = vector.checkpoints[item.checkpoint];
    const subtree = { origin, start: 0n, end: 1n, root: hex(rootHex) }, bytes = signature('witness', subtreeInput({ name, ...subtree }));
    const { signatures, notListed } = verifySubtreeSignatures(subtree, [keyID, flip(keyID, item.idByte)].map(id => ({ keyName: name, keyIDHex: id.toString('hex'), signature: bytes })), policyOf(vector, item.policy));
    return { expected: 'VALID', signatures: signatures.length, notListed: notListed.length };
  }),
};
// A request for the first entry of a tree with one entry. It needs no proof.
function requestOf(vector, item) {
  const { rootHex } = vector.checkpoints[item.checkpoint];
  return encodeSubtreeRequest({ start: 0n, end: 1n, root: hex(rootHex), proof: [], checkpoint: noteOf(vector, item) });
}

export const runCase = (vector, item, signature = storedSignature(vector)) => runners[item.call] ? runners[item.call](vector, item, signature) : calls.runCase(vector, item, signature);
