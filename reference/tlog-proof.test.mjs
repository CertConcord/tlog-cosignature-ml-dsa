import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { describeProof, proofBytes } from './tlog-proof-fixtures.mjs';
import { formatTlogProof, parseTlogProof, tlogLeafHash, verifyTlogProof } from './tlog-proof.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-proof.json', import.meta.url)));
const sha = value => createHash('sha256').update(value).digest('hex');
const hex = value => Buffer.from(value, 'hex');
const outcome = run => { try { return { code: 'VALID', value: run() }; } catch (error) { return { code: error.code, error }; } };
const policyOf = (item, counting = countingForCase(item.id)) => parseTlogPolicy(Buffer.from(vector.policies[item.policy]), counting);
const byID = id => vector.cases.find(item => item.id === 'tlog-proof-' + id);

for (const item of vector.cases) test(item.id, async () => {
  if (item.kind === 'format') {
    const { code, value } = outcome(() => formatTlogProof({ index: BigInt(item.index), proof: item.hashesHex.map(hex),
      checkpoint: vector.checkpoints[item.checkpoint], unauthenticatedExtra: item.extraHex === null ? null : hex(item.extraHex) }));
    assert.equal(code, item.expected);
    if (value) {
      assert.deepEqual(value, proofBytes(vector, item));
      assert.equal(sha(value), item.fileSha256);
    }
    return;
  }
  const bytes = proofBytes(vector, item);
  assert.equal(bytes.length, item.fileBytes);
  assert.equal(sha(bytes), item.fileSha256);
  if (item.kind === 'parse') {
    const { code, value } = outcome(() => parseTlogProof(bytes));
    assert.equal(code, item.expected);
    if (value) assert.equal(value.checkpoint, vector.checkpoints[item.checkpoint]);
    return;
  }
  const file = parseTlogProof(bytes);
  const replay = counting => outcome(() => verifyTlogProof(file, hex(item.leafHashHex), policyOf(item, counting), item.settings));
  const { code, value, error } = replay();
  assert.equal(code, item.expected);
  const counting = countingForCase(item.id);
  if (code === 'TLOG_POLICY_QUORUM_NOT_MET') removeCountMarker(error, counting);
  if (item.id === 'tlog-proof-witnesses-stale') {
    assert.deepEqual(error.notCounted.map(({ reason }) => reason), ['STALE', 'ALGORITHM']);
    const open = replay({ countMlDsa44: true });
    assert.equal(open.code, item.expected);
    assert.deepEqual(open.error.notCounted.map(({ reason }) => reason), ['STALE', 'STALE']);
  }
  if (value) assert.deepEqual(describeProof(removeCountMarker(value, counting)), item.result);
  await checkCountingDefault(item.id, { code: item.expected, result: item.result }, () => {
    const { code, value } = replay();
    return { code, result: value && describeProof(value) };
  });
  // Every accepted file without an empty extra line is reproduced byte for byte.
  if (value && file.unauthenticatedExtra?.length !== 0) assert.deepEqual(formatTlogProof(file), bytes);
});

test('extra data is readable before verification and never changes the result', () => {
  const values = ['extra', 'extra-changed', 'extra-empty', 'size-5-index-2'].map(id => {
    const item = byID(id), file = parseTlogProof(proofBytes(vector, item));
    const result = verifyTlogProof(file, hex(item.leafHashHex), policyOf(item), item.settings);
    assert.equal(JSON.stringify(Object.keys(result)).toLowerCase().includes('extra'), false);
    return [file.unauthenticatedExtra?.toString() ?? null, JSON.stringify(describeProof(result))];
  });
  assert.deepEqual(values.map(value => value[0]), ['vrf-proof', 'other', '', null]);
  assert.equal(new Set(values.map(value => value[1])).size, 1);
  const refused = byID('other-leaf');
  const head = refused.head.replace('index', 'extra dnJmLXByb29m\nindex');
  assert.equal(parseTlogProof(proofBytes(vector, { ...refused, head })).unauthenticatedExtra.toString(), 'vrf-proof');
});

test('the leaf hash function follows RFC 6962 and matches the vectors', () => {
  assert.equal(tlogLeafHash(Buffer.alloc(0)).toString('hex'), '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d');
  for (let index = 0; index < 8; index++)
    assert.equal(tlogLeafHash(Buffer.from(vector.recordPrefixAscii + String(index).padStart(4, '0'))).toString('hex'), byID(`size-8-index-${index}`).leafHashHex);
  for (const value of ['text', null, [1], new Proxy(Buffer.alloc(1), {})]) assert.throws(() => tlogLeafHash(value), { code: 'TLOG_PROOF_RECORD' });
});

test('only parsed files, native bytes and a parsed policy are accepted', () => {
  const item = byID('size-5-index-2'), bytes = proofBytes(vector, item);
  for (const value of [bytes.toString(), null, [...bytes.subarray(0, 4)], new Proxy(bytes, {}), new DataView(new ArrayBuffer(4))])
    assert.throws(() => parseTlogProof(value), { code: 'TLOG_PROOF_ENCODING' });
  const backing = new Uint8Array(bytes.length + 7);
  backing.set(bytes, 3);
  const view = backing.subarray(3, 3 + bytes.length);
  Object.defineProperty(view, 'length', { value: 1 });
  const file = parseTlogProof(view), leaf = hex(item.leafHashHex), policy = policyOf(item);
  backing.fill(0);
  for (const value of [undefined, bytes, { ...file }, new Proxy(file, {})])
    assert.throws(() => verifyTlogProof(value, leaf, policy, item.settings), { code: 'TLOG_PROOF' });
  for (const value of [undefined, item.leafHashHex, new Proxy(leaf, {})])
    assert.throws(() => verifyTlogProof(file, value, policy, item.settings), { code: 'TLOG_PROOF_LEAF_HASH' });
  assert.throws(() => verifyTlogProof(file, leaf, { ...policy }, item.settings), { code: 'TLOG_POLICY' });
  assert.throws(() => verifyTlogProof(file, leaf, policy), { code: 'TLOG_POLICY_TIME' });
  // Changing the returned hashes does not change what is verified.
  file.proof[0].fill(0);
  assert.throws(() => { file.index = 0n; }, TypeError);
  assert.equal(verifyTlogProof(file, leaf, policy, item.settings).index, 2n);
});

test('formatting takes an exact index and native 32-byte hashes', () => {
  const file = parseTlogProof(proofBytes(vector, byID('size-5-index-2')));
  const fields = { index: file.index, proof: file.proof, checkpoint: file.checkpoint };
  assert.equal(parseTlogProof(formatTlogProof(fields)).unauthenticatedExtra, null);
  assert.throws(() => formatTlogProof({ ...fields, index: 2 }), { code: 'TLOG_PROOF_INDEX' });
  assert.throws(() => formatTlogProof({ ...fields, proof: new Proxy(file.proof, {}) }), { code: 'TLOG_PROOF_HASH' });
  assert.throws(() => formatTlogProof({ ...fields, proof: [, file.proof[0]] }), { code: 'TLOG_PROOF_HASH' });
  assert.throws(() => formatTlogProof({ ...fields, checkpoint: Buffer.from(file.checkpoint) }), { code: 'CHECKPOINT_ENCODING' });
  assert.throws(() => formatTlogProof({ ...fields, unauthenticatedExtra: 'text' }), { code: 'TLOG_PROOF_EXTRA' });
  assert.throws(() => formatTlogProof({ ...fields, unauthenticatedExtra: Buffer.alloc(1572864) }), { code: 'TLOG_PROOF_ENCODING' });
});
