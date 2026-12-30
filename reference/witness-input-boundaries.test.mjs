import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { ed25519KeyID, maxRequestBytes } from './add-checkpoint.mjs';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { verifyConsistency } from './consistency.mjs';
import { mlDsa87KeyID, subtreeInput } from './extension.mjs';
import { verifySubtreeSignatures } from './subtree-collect.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof } from './tlog-proof.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { joinedHash, leafHash, removablePartialFiles } from './tlog-tiles.mjs';
import { checkWitnessState } from './witness-restore.mjs';

const origin = 'log.example/input', name = 'witness.example/input', at = 1700000100;
const empty = createHash('sha256').digest(), leaf = leafHash(Buffer.from('first')), other = leafHash(Buffer.from('second'));
const log = generateKeyPairSync('ed25519'), witness = generateKeyPairSync('ml-dsa-87');
const logID = ed25519KeyID(origin, log.publicKey), witnessID = mlDsa87KeyID(name, witness.publicKey);
const verifier = Buffer.concat([Buffer.from([1]), log.publicKey.export({ format: 'raw-public' })]).toString('base64');
const policy = parseTlogPolicy(Buffer.from(
  `log ${origin}+${logID.toString('hex')}+${verifier}\nwitness w ${mlDsa87WitnessVerifierKey(name, witness.publicKey)}\nquorum w\n`));
const settings = { name, publicKey: witness.publicKey, logKeys: () => [{ name: origin, publicKey: log.publicKey }],
  clock: () => at, sign: input => sign(null, input, witness.privateKey) };

const line = (name, ...parts) => `— ${name} ${Buffer.concat(parts).toString('base64')}\n`;
function checkpoint(size, root) {
  const body = `${origin}\n${size}\n${root.toString('base64')}\n`;
  return body + '\n' + line(origin, logID, sign(null, Buffer.from(body), log.privateKey));
}
function witnessSignature(size, root, timestamp = 0n) {
  return settings.sign(subtreeInput({ name, origin, start: 0n, end: size, root, timestamp }));
}
function cosigned(root) {
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  return checkpoint(1n, root) + line(name, witnessID, stamp, witnessSignature(1n, root, BigInt(at)));
}
const noRead = () => assert.fail('unexpected read');
const iteratorOver = (values, visible) => Object.assign(values, { [Symbol.iterator]: () => visible.values() });

for (const [label, first, second, restore, error] of [
  ['log', checkpoint(1n, leaf), checkpoint(1n, other),
    notes => checkLogState(null, notes, policy, { readFile: noRead }), 'TLOG_RESTORE_SETTINGS'],
  ['witness', cosigned(leaf), cosigned(other),
    notes => checkWitnessState(null, notes, settings, { readTile: noRead }), 'WITNESS_RESTORE_SETTINGS'],
]) {
  test(`${label} restore compares own notes even if the iterator omits one`, async () => {
    const result = await restore(iteratorOver([first, second], [first]));
    assert.equal(result.result, 'INCONSISTENT');
  });

  test(`${label} restore refuses a missing slot within the original length`, async () => {
    const notes = [first, second];
    Object.defineProperty(notes, 0, { get() { notes.length = 1; return first; } });
    await assert.rejects(restore(notes), { code: error });
  });
}

test('log restore refuses a note inherited by the array', async () => {
  const parent = Object.assign(Object.create(Array.prototype), { 0: checkpoint(0n, empty) });
  const notes = Object.setPrototypeOf(Array(1), parent);
  await assert.rejects(checkLogState(null, notes, policy, { readFile: noRead }), { code: 'TLOG_RESTORE_SETTINGS' });
});

test('proof formatting uses the original own proof slots', () => {
  const proof = iteratorOver([other], []);
  const file = formatTlogProof({ index: 0n, proof, checkpoint: checkpoint(2n, joinedHash(leaf, other)) });
  assert.deepEqual(parseTlogProof(file).proof, [other]);
  const shortens = [other, leaf];
  Object.defineProperty(shortens, 0, { get() { shortens.length = 1; return other; } });
  assert.throws(() => formatTlogProof({ index: 0n, proof: shortens, checkpoint: checkpoint(2n, joinedHash(leaf, other)) }),
    { code: 'TLOG_PROOF_HASH' });
});

test('inconsistency evidence uses the original own proof slots', () => {
  const evidence = { storedNote: checkpoint(1n, other), receivedNote: checkpoint(2n, joinedHash(leaf, other)),
    computedRoot: leaf, proof: iteratorOver([other], []) };
  assert.equal(verifyInconsistency(evidence, policy).received.size, 2n);
  evidence.proof = [other, leaf];
  Object.defineProperty(evidence.proof, 0, { get() { evidence.proof.length = 1; return other; } });
  assert.throws(() => verifyInconsistency(evidence, policy), { code: 'CHECKPOINT_FOLLOW_EVIDENCE' });
});

test('subtree signature verification uses the original own signature slots', () => {
  const subtree = { origin, start: 0n, end: 1n, root: leaf };
  const signature = { keyName: name, keyIDHex: witnessID.toString('hex'), signature: witnessSignature(1n, leaf) };
  assert.equal(verifySubtreeSignatures(subtree, iteratorOver([signature], []), policy).quorumMet, true);
  const signatures = [signature, signature];
  Object.defineProperty(signatures, 0, { get() { signatures.length = 1; return signature; } });
  assert.throws(() => verifySubtreeSignatures(subtree, signatures, policy), { code: 'SUBTREE_SIGNATURES_INPUT' });
});

test('partial file removal uses the original own path slots', () => {
  const partial = 'tile/entries/000.p/1', full = 'tile/entries/000';
  assert.deepEqual(removablePartialFiles(256n, iteratorOver([partial, full], [])), [partial]);
  const paths = [partial, full];
  Object.setPrototypeOf(paths, Object.assign(Object.create(Array.prototype), { 1: full }));
  delete paths[1];
  assert.throws(() => removablePartialFiles(256n, paths), { code: 'TLOG_TILES_INPUT' });
});

test('consistency rejects sizes outside unsigned 64-bit range', () => {
  const tooLarge = 2n ** 64n;
  assert.equal(verifyConsistency(0n, tooLarge - 1n, empty, leaf, []), true);
  assert.equal(verifyConsistency(0n, tooLarge, empty, leaf, []), false);
  assert.equal(verifyConsistency(tooLarge, tooLarge, leaf, leaf, []), false);
});

test('consistency checks intrinsic lengths of roots and proof nodes', () => {
  const short = Object.defineProperty(Buffer.alloc(31), 'length', { value: 32 });
  assert.equal(verifyConsistency(1n, 1n, short, short, []), false);
  const root = joinedHash(leaf, other);
  const shadowed = Object.defineProperty(Buffer.from(other), 'length', { get: noRead });
  assert.equal(verifyConsistency(1n, 2n, leaf, root, [shadowed]), true);
});

for (const commit of [commitAddCheckpoint, commitThenSign]) {
  test(`${commit.name} does not read an own byteLength getter`, async () => {
    const request = Buffer.from('old 0\n\n' + checkpoint(1n, leaf));
    Object.defineProperty(request, 'byteLength', { get: noRead });
    let record = null;
    const store = { read: async () => record, replace: async (_, previous, next) => {
      assert.equal(previous, null);
      record = next;
      return true;
    }, publish: async () => true };
    assert.equal((await commit(request, settings, store)).status, 200);
  });

  test(`${commit.name} refuses oversized requests before copying`, async ({ mock }) => {
    const size = maxRequestBytes + 1, request = Buffer.alloc(size);
    const alloc = Buffer.alloc;
    const calls = mock.method(Buffer, 'alloc', (length, ...args) => alloc(length, ...args));
    const store = { read: noRead, replace: noRead, publish: noRead };
    assert.deepEqual(await commit(request, settings, store), { status: 400, body: '' });
    assert.equal(calls.mock.calls.some(({ arguments: [length] }) => length === size), false);
  });
}
