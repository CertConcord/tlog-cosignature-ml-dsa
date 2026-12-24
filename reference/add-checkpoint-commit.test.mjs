import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { commitAddCheckpoint, maxCommitAttempts } from './add-checkpoint-commit.mjs';
import { expectedOf, publicKeyOf, runCase } from './add-checkpoint-commit-fixtures.mjs';
import { subtreeInput } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint-commit.json', import.meta.url)));
const witness = vector.keys.witness;
const signatures = new Map(Object.values(vector.lines).map(({ key, checkpoint, timestamp, text }) => {
  const { origin, size, rootHex } = vector.checkpoints[checkpoint];
  const input = subtreeInput({ name: witness.name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [`${key} ${input.toString('hex')}`, Buffer.from(text.slice(0, -1).split(' ')[2], 'base64').subarray(12)];
}));
const signer = (key, input) => signatures.get(`${key} ${Buffer.from(input).toString('hex')}`);

assert.equal(vector.cases.length, 50);
for (const item of vector.cases) test(item.id, async () => {
  const outcome = await runCase(vector, item, signer);
  assert.deepEqual(outcome, { answers: item.answers, signerCalls: item.signerCalls, history: item.history });
  assert.equal(expectedOf(outcome), item.expected);
});

const checkpoint = vector.checkpoints.n5;
const stored = () => ({ origin: checkpoint.origin, size: 5n, root: Buffer.from(checkpoint.rootHex, 'hex'), timestamp: BigInt(vector.at - 60), monitorNote: '' });
const body = () => Buffer.from(vector.requests['5-n7'].text);
const settings = { name: witness.name, publicKey: publicKeyOf(witness), clock: () => vector.at, sign: input => signer('witness', input),
  logKeys: origin => [{ name: origin, publicKey: publicKeyOf(vector.keys.log) }] };
const memory = () => ({ record: stored(), async read() { return this.record; }, async replace(origin, previous, record) { this.written = { origin, previous, record }; return true; } });

test('the store gets the compared state and the whole new record', async () => {
  const store = memory();
  assert.equal((await commitAddCheckpoint(body(), settings, store)).status, 200);
  const { origin, previous, record } = store.written, { size, rootHex } = vector.checkpoints.n7;
  assert.equal(origin, checkpoint.origin);
  assert.deepEqual(previous, { origin, size: 5n, root: Buffer.from(checkpoint.rootHex, 'hex'), timestamp: BigInt(vector.at - 60) });
  const { monitorNote, ...state } = record;
  assert.deepEqual(state, { origin, size: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(vector.at) });
  // The record is one that `read` can give back.
  store.record = record;
  assert.deepEqual(await commitAddCheckpoint(body(), settings, store), { status: 409, body: '7\n', contentType: 'text/x.tlog.size' });
  assert.ok(monitorNote.startsWith(`${origin}\n${size}\n`));
});

test('later changes to the request and the record have no effect', async () => {
  const request = body(), store = memory(), { read, replace } = store;
  store.read = async function () { request.fill(0); return read.call(this); };
  store.replace = async function (origin, previous, record) { this.record.size = 9n; this.record.root.fill(0); record.size = 1n; return replace.call(this, origin, previous, record); };
  assert.equal((await commitAddCheckpoint(request, settings, store)).status, 200);
  assert.deepEqual([store.written.previous.size, store.written.previous.root.toString('hex')], [5n, checkpoint.rootHex]);
});

test('wrong settings, stores and request types reach no signer', async () => {
  const unused = { ...settings, sign: () => assert.fail('signer') }, store = memory(), refused = (request, options, target, code) =>
    assert.rejects(commitAddCheckpoint(request, options, target), { code });
  for (const attempts of [0, -1, 1.5, '4', null, maxCommitAttempts + 1]) await refused(body(), { ...unused, attempts }, store, 'ADD_CHECKPOINT_POLICY');
  for (const key of ['clock', 'logKeys', 'sign']) await refused(body(), { ...unused, [key]: undefined }, store, 'ADD_CHECKPOINT_POLICY');
  await refused(body(), { ...unused, clock: () => 0 }, store, 'ADD_CHECKPOINT_POLICY');
  await refused(body(), undefined, store, 'ADD_CHECKPOINT_POLICY');
  for (const target of [undefined, null, {}, { read: store.read }, { replace: store.replace }]) await refused(body(), unused, target, 'ADD_CHECKPOINT_POLICY');
  for (const request of [undefined, null, vector.requests['5-n7'].text, new Proxy(body(), {}), new DataView(new ArrayBuffer(8))]) await refused(request, unused, store, 'ADD_CHECKPOINT_REQUEST_BYTES');
  assert.equal(store.written, undefined);
});
