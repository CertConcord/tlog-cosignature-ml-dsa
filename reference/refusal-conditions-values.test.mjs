// Values that no text can show: a proxy, a promise, a missing function. Without one condition
// of the code, the call accepts the value or gives another error.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, KeyObject, sign } from 'node:crypto';
import test from 'node:test';
import { admitResponseKey, postAddCheckpoint } from './add-checkpoint-client.mjs';
import { commitAddCheckpoint } from './add-checkpoint-commit.mjs';
import { processMonitorCheckpoint } from './add-checkpoint.mjs';
import { postSignSubtree } from './client.mjs';
import { verifyConsistency } from './consistency.mjs';
import { admitMlDsa44PublicKey, mlDsa87KeyID, selectMlDsa87Key, subtreeInput } from './extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { snapshotLogKeys } from './log-keys.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseVerifierKey } from './tlog-policy.mjs';
import { formatTlogProof } from './tlog-proof.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), ed25519 = generateKeyPairSync('ed25519').publicKey;
const name = 'witness.example/values', origin = 'log.example/values', url = new URL('http://127.0.0.1:1/');
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const signed = input => sign(null, input, { key: privateKey, context: Buffer.alloc(0) });
const unused = () => assert.fail('must not be called');
const throwsCode = (call, code) => assert.throws(call, error => error.code === code);
const rejectsCode = (call, code) => assert.rejects(call, error => error.code === code);

test('monitor client: a URL object as the prefix', () => rejectsCode(getMonitorCheckpoint(url, origin), 'MONITOR_HTTP_URL'));
test('add-checkpoint client: a URL object as the prefix', () => rejectsCode(postAddCheckpoint(url, ''), 'ADD_CHECKPOINT_HTTP_URL'));
test('subtree client: a URL object as the prefix', () => rejectsCode(postSignSubtree(url, '', { name, publicKey, at: 1 }), 'SUBTREE_HTTP_URL'));
test('add-checkpoint client: a bad name and an Ed25519 key', () => throwsCode(() => admitResponseKey('a b', ed25519), 'SUBTREE_NAME'));

const append = state => commitAppend([Buffer.from('entry')], { origin, publicKey, sign: signed, clock: () => 1 },
  { read: async () => state, readFile: async () => null, replace: async () => true, writeFile: async () => {}, publish: async () => {} });
const state = files => ({ size: 0n, root: sha256(), files });
test('append: a proxy of a stored state', () => rejectsCode(append(new Proxy(state([]), {})), 'TLOG_COMMIT_READ'));
test('append: a string as the bytes of a stored file', () => rejectsCode(append(state([{ path: 'tile/0/000.p/1', bytes: 'x' }])), 'TLOG_COMMIT_READ'));

test('proof file: a symbol as the checkpoint', () => throwsCode(() => formatTlogProof({ index: 0n, proof: [], checkpoint: Symbol('note') }), 'CHECKPOINT_ENCODING'));
test('monitor request: no lookup and a bad path', () => throwsCode(() => processMonitorCheckpoint('x', null), 'MONITOR_POLICY'));

const entry = { name: origin, publicKey: ed25519 };
for (const [title, list] of [['a proxy of a list', new Proxy([entry], {})], ['a proxy of an entry', [new Proxy(entry, {})]], ['a number as the name of an Ed25519 key', [{ ...entry, name: 5 }]]])
  test(`log keys: ${title}`, () => throwsCode(() => snapshotLogKeys(list, 'CALLER_CODE'), 'CALLER_CODE'));

test('commit: text as the request and no log keys', () =>
  rejectsCode(commitAddCheckpoint('x', { name, publicKey, clock: () => 1, sign: unused }, { read: unused, replace: unused }), 'ADD_CHECKPOINT_REQUEST_BYTES'));

test('consistency: a proof hash that the array inherits', () => {
  const oldRoot = sha256(Buffer.from('old')), node = sha256(Buffer.from('node')), newRoot = sha256(Buffer.from([1]), oldRoot, node);
  assert.equal(verifyConsistency(1n, 2n, oldRoot, newRoot, [node]), true);
  assert.equal(verifyConsistency(1n, 2n, oldRoot, newRoot, Object.setPrototypeOf(new Array(1), { 0: node })), false);
});

test('ML-DSA-44 key: null', () => throwsCode(() => admitMlDsa44PublicKey(null), 'NOTE_KEY_SCHEME'));
test('key ID: a plain object with the prototype of KeyObject', () => {
  const input = { key: publicKey.export({ format: 'der', type: 'spki' }), format: 'der', type: 'spki' };
  assert.equal(mlDsa87KeyID(name, input).length, 4);
  throwsCode(() => mlDsa87KeyID(name, Object.create(KeyObject.prototype, Object.getOwnPropertyDescriptors(input))), 'NOTE_KEY_SCHEME');
});
test('key candidates: the name getter removes the key', () => {
  const candidate = { get name() { delete this.publicKey; return name; }, publicKey };
  throwsCode(() => selectMlDsa87Key(name, mlDsa87KeyID(name, publicKey), [candidate]), 'NOTE_KEY_CANDIDATES');
});

const settings = extra => ({ name, publicKey, at: 5, originKnown: () => true, sign: signed, ...extra });
test('sign-subtree: no signer and bytes over the limit', () => throwsCode(() => processSignSubtreeBytes(Buffer.alloc(1048577), settings({ sign: undefined })), 'SUBTREE_POLICY'));
test('sign-subtree: no signer and a bad request', () => throwsCode(() => processSignSubtree('x', settings({ sign: undefined })), 'SUBTREE_POLICY'));
test('sign-subtree: a promise of false as the answer of originKnown', () => {
  // A request for [0, 1) of a tree with one leaf.
  const root = sha256(Buffer.from([0]), Buffer.from('entry')), time = Buffer.from('0000000000000005', 'hex');
  const line = Buffer.concat([mlDsa87KeyID(name, publicKey), time, signed(subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp: 5n }))]);
  const hash = root.toString('base64'), request = `subtree 0 1\n${hash}\n\n${origin}\n1\n${hash}\n\n\u2014 ${name} ${line.toString('base64')}\n`;
  assert.equal(processSignSubtree(request, settings()).status, 200);
  assert.equal(processSignSubtree(request, settings({ originKnown: () => false, sign: unused })).status, 404);
  throwsCode(() => processSignSubtree(request, settings({ originKnown: async () => false, sign: unused })), 'SUBTREE_POLICY');
});
test('verifier key: undefined', () => throwsCode(() => parseVerifierKey(undefined, 'log'), 'VERIFIER_KEY'));
