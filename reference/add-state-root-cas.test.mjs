import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { emptyTreeHash } from './consistency.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-state-root-cas.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = entry => {
  const bytes = Buffer.from(entry.utf8Hex, 'hex');
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha(bytes), entry.sha256);
  return bytes;
};
const roots = {
  empty: vector.roots.emptyHex,
  old7: vector.roots.old7Hex,
  wrong: vector.roots.wrongHex,
  firstNew7: vector.roots.firstNew7Hex,
  extendNew13: vector.roots.extendNew13Hex,
};
const root = label => Buffer.from(roots[label], 'hex');
assert.deepEqual(vector.storage, { previousRootBytes: 32, underlyingBytes: 32, byteOffset: 0,
  distinctFromNewRoot: true, canonicalZeroStableAcrossSigner: true });
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const log = createPublicKey({ key: Buffer.from(vector.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });

function attempt(item, { mutateEmptyOnSign = false } = {}) {
  const wire = vector.wires[item.wire];
  const request = raw(wire.request);
  const response = raw(wire.candidateResponse);
  const signature = Buffer.from(response.toString('utf8').trimEnd().split(' ').at(-1), 'base64').subarray(12);
  const sourceRoot = item.stateRoot === null ? null : root(item.stateRoot);
  const savedEmpty = Buffer.from(emptyTreeHash);
  let signerCalls = 0;
  let result;
  try { result = processAddCheckpoint(request.toString('utf8'), {
    name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => sourceRoot === null ? { size: BigInt(item.stateSize), timestamp: 0n }
      : { size: BigInt(item.stateSize), root: sourceRoot, timestamp: 1n },
    sign() {
      signerCalls++;
      if (mutateEmptyOnSign) emptyTreeHash.fill(0);
      return Buffer.from(signature);
    },
  }); } finally { if (mutateEmptyOnSign) savedEmpty.copy(emptyTreeHash); }
  assert.equal(result.status, 200);
  assert.deepEqual(Buffer.from(result.body), response);
  assert.equal(signerCalls, item.signerCalls);
  assert.equal(result.record.previousSize, BigInt(item.stateSize));
  assert.equal(result.record.origin, vector.log.origin);
  assert.equal(Buffer.isBuffer(result.record.previousRoot), true);
  assert.equal(result.record.previousRoot.length, vector.storage.previousRootBytes);
  assert.equal(result.record.previousRoot.byteOffset, vector.storage.byteOffset);
  assert.equal(result.record.previousRoot.buffer.byteLength, vector.storage.underlyingBytes);
  if (vector.storage.distinctFromNewRoot) assert.notEqual(result.record.previousRoot.buffer, result.record.root.buffer);
  assert.notEqual(result.record.previousRoot.buffer, emptyTreeHash.buffer);
  assert.deepEqual(result.record.previousRoot, root(item.expectedPreviousRoot));
  assert.deepEqual(result.record.root, root(item.wire === 'first' ? 'firstNew7' : 'extendNew13'));
  if (sourceRoot !== null) {
    assert.notEqual(result.record.previousRoot, sourceRoot);
    assert.notEqual(result.record.previousRoot.buffer, sourceRoot.buffer);
  }
  if (item.mutateCallerRootAfterCandidate) {
    sourceRoot.fill(0);
    assert.deepEqual(result.record.previousRoot, root(item.expectedPreviousRoot));
  }
  return result;
}

function atomicCommit(current, record) {
  if (current.origin !== record.origin || current.size !== record.previousSize ||
      !current.root.equals(record.previousRoot) || current.timestamp !== record.previousTimestamp) return false;
  current.size = record.size;
  current.root = Buffer.from(record.root);
  current.timestamp = record.timestamp;
  current.monitorNote = record.monitorNote;
  return true;
}

for (const item of vector.cases) {
  test(`add-checkpoint atomic state: ${item.id}`, () => {
    const candidate = attempt(item);
    const current = { origin: item.currentOrigin, size: BigInt(item.currentSize), root: root(item.currentRoot),
      timestamp: item.currentSize === '0' ? 0n : 1n };
    const committed = atomicCommit(current, candidate.record);
    const released = committed ? Buffer.from(candidate.body) : null;
    assert.equal(committed, item.committed);
    if (item.releasedResponse === null) assert.equal(released, null);
    else assert.deepEqual(released, raw(vector.wires[item.releasedResponse].candidateResponse));
    if (committed) {
      assert.equal(current.size, candidate.record.size);
      assert.deepEqual(current.root, candidate.record.root);
      assert.equal(current.monitorNote, candidate.record.monitorNote);
    } else {
      assert.equal(current.size, BigInt(item.currentSize));
      assert.deepEqual(current.root, root(item.currentRoot));
      assert.equal(current.monitorNote, undefined);
    }
  });
}

test('zero-size previousRoot is private from the canonical empty hash', () => {
  const item = vector.cases.find(entry => entry.id === 'add-root-cas-zero-empty-root');
  const first = attempt(item);
  const expected = Buffer.from(emptyTreeHash);
  assert.deepEqual(first.record.previousRoot, expected);
  assert.notEqual(first.record.previousRoot, emptyTreeHash);
  first.record.previousRoot.fill(0);
  assert.deepEqual(emptyTreeHash, expected);
  const second = attempt(item);
  assert.deepEqual(second.record.previousRoot, expected);
});

test('zero-size previousRoot stays canonical when the signer mutates the public empty hash', () => {
  const item = vector.cases.find(entry => entry.id === 'add-root-cas-zero-empty-root');
  const expected = root('empty');
  const candidate = attempt(item, { mutateEmptyOnSign: true });
  assert.deepEqual(candidate.record.previousRoot, expected);
  assert.deepEqual(emptyTreeHash, expected);
});
