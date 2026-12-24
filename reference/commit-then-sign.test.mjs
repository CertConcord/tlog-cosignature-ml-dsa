import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { publicKeyOf } from './add-checkpoint-commit-fixtures.mjs';
import { expectedOf, runCase, source } from './commit-then-sign-fixtures.mjs';
import { subtreeInput } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/commit-then-sign.json', import.meta.url)));
const witness = vector.keys.witness, stored = new Map(), byID = new Map();
for (const [id, { key, checkpoint, timestamp, text }] of Object.entries(vector.lines)) {
  const { origin, size, rootHex } = source.checkpoints[checkpoint];
  const input = subtreeInput({ name: witness.name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  const entry = { id, signature: Buffer.from(text.slice(0, -1).split(' ')[2], 'base64').subarray(12) };
  stored.set(`${key} ${input.toString('hex')}`, entry);
  byID.set(id, entry);
}
const signer = (key, input, other) => other ? byID.get(other) : stored.get(`${key} ${Buffer.from(input).toString('hex')}`);

assert.equal(vector.cases.length, 40);
for (const item of vector.cases) test(item.id, async () => {
  const outcome = await runCase(vector, item, signer);
  assert.deepEqual(outcome, { answers: item.answers, writes: item.writes, signed: item.signed, published: item.published });
  assert.equal(expectedOf(outcome), item.expected);
});

const { origin, rootHex } = source.checkpoints.n5, next = source.checkpoints.n7;
const body = () => Buffer.from(source.requests['5-n7'].text);
const settings = { name: witness.name, publicKey: publicKeyOf(witness), clock: () => source.at, sign: input => signer('witness', input).signature,
  logKeys: name => [{ name, publicKey: publicKeyOf(source.keys.log) }] };
const memory = () => ({
  record: { origin, size: 5n, root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(source.at - 60) },
  async read() { return this.record; },
  async replace(name, previous, record) { this.record = record; return true; },
  async publish(...values) { this.published = values; return true; },
});

test('a signer that returns its value directly works, and the methods keep their store', async () => {
  const store = memory(), answer = await commitThenSign(body(), settings, store);
  assert.deepEqual([answer.status, answer.noteStored], [200, true]);
  const state = { origin, size: BigInt(next.size), root: Buffer.from(next.rootHex, 'hex'), timestamp: BigInt(source.at) };
  assert.deepEqual(store.record, state);
  assert.deepEqual(store.published.slice(0, 2), [origin, state]);
  assert.ok(store.published[2].startsWith(`${origin}\n${next.size}\n`) && store.published[2].endsWith(answer.body));
});

test('a store that changes its record does not change the note', async () => {
  const store = memory();
  store.replace = async (name, previous, record) => { store.record = { ...record, root: Buffer.from(record.root) }; record.root.fill(0); record.size = 1n; return true; };
  assert.equal((await commitThenSign(body(), settings, store)).status, 200);
  assert.deepEqual([store.published[1].size, store.published[1].root.toString('hex')], [7n, next.rootHex]);
});

test('later requests of one log do not wait for a slow signer', async () => {
  const store = memory(), order = [], first = Promise.withResolvers();
  const slow = commitThenSign(body(), { ...settings, sign: async input => { await first.promise; return settings.sign(input); } }, store).then(({ status }) => order.push(['7', status]));
  for (let turn = 0; turn < 100 && store.record.size !== 7n; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(store.record.size, 7n);
  const larger = commitThenSign(Buffer.from(source.requests['7-n13'].text), settings, store).then(({ status }) => order.push(['13', status]));
  await Promise.race([larger, new Promise(resolve => setTimeout(resolve, 2000))]);
  first.resolve();
  await Promise.all([slow, larger]);
  assert.deepEqual(order, [['13', 200], ['7', 409]]);
});

test('a state that does not cover the stored one releases no cosignature', async () => {
  const written = { origin, size: 7n, root: Buffer.from(next.rootHex, 'hex'), timestamp: BigInt(source.at) };
  for (const state of [null, { ...written, size: 5n, root: Buffer.from(rootHex, 'hex') }, { ...written, timestamp: written.timestamp - 1n }, { ...written, root: Buffer.alloc(32, 1) }, { ...written, origin: 'log.example/b' }]) {
    const store = memory();
    store.replace = async () => { store.record = state; return true; };
    await assert.rejects(commitThenSign(body(), settings, store), { code: 'ADD_CHECKPOINT_STORE' });
    assert.equal(store.published, undefined);
  }
});

// The reason for commitThenSign. The signatures are those of the add-checkpoint commit vectors.
test('commitAddCheckpoint signs a second tree after a lost signer answer', async () => {
  const signed = [], store = memory();
  const sign = input => {
    const line = Object.values(source.lines).find(({ key, checkpoint }) => key === 'witness' && Buffer.from(source.checkpoints[checkpoint].rootHex, 'hex').equals(input.subarray(-32)));
    signed.push(line.checkpoint);
    if (signed.length === 1) throw Object.assign(new Error('lost'), { code: 'LOST' });
    return Buffer.from(line.text.slice(0, -1).split(' ')[2], 'base64').subarray(12);
  };
  const old = { ...settings, name: source.keys.witness.name, publicKey: publicKeyOf(source.keys.witness), sign };
  await assert.rejects(commitAddCheckpoint(Buffer.from(source.requests['5-n13'].text), old, store), { code: 'LOST' });
  assert.equal((await commitAddCheckpoint(Buffer.from(source.requests['5-n13-other'].text), old, store)).status, 200);
  assert.deepEqual(signed, ['n13', 'n13-other']);
});

test('wrong settings, stores and request types reach no store and no signer', async () => {
  const unused = { ...settings, sign: () => assert.fail('signer') }, store = { read: () => assert.fail('read'), replace: () => assert.fail('replace'), publish: () => assert.fail('publish') };
  const refused = (request, options, target, code) => assert.rejects(commitThenSign(request, options, target), { code });
  for (const key of ['clock', 'logKeys', 'sign']) await refused(body(), { ...unused, [key]: undefined }, store, 'ADD_CHECKPOINT_POLICY');
  await refused(body(), { ...unused, attempts: 17 }, store, 'ADD_CHECKPOINT_POLICY');
  await refused(body(), undefined, store, 'ADD_CHECKPOINT_POLICY');
  for (const target of [undefined, null, ...['read', 'replace', 'publish'].map(key => ({ ...store, [key]: undefined }))]) await refused(body(), unused, target, 'ADD_CHECKPOINT_POLICY');
  for (const request of [undefined, source.requests['5-n7'].text, new Proxy(body(), {})]) await refused(request, unused, store, 'ADD_CHECKPOINT_REQUEST_BYTES');
  assert.deepEqual(await commitThenSign(Buffer.from(source.requests['0-x7'].text), { ...unused, logKeys: () => null }, store), { status: 404, body: '' });
  assert.deepEqual(await commitThenSign(Buffer.alloc(1048577), unused, store), { status: 400, body: '' });
  assert.deepEqual(await commitThenSign(Buffer.from([0xff]), unused, store), { status: 400, body: '' });
});
