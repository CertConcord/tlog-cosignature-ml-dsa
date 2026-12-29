import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { createServer } from 'node:http';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { cosignatureLine } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { postSignSubtree } from './client.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { isAbortSignal } from './signal.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { createTileReader } from './tile-client.mjs';
import { checkLogFiles } from './tlog-files.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { encodeSubtreeRequest } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
// A second public key, for a role that must not have the key of the log. It never signs.
const otherKey = createPublicKey({ format: 'der', type: 'spki',
  key: Buffer.concat([Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex'), Buffer.alloc(2592, 1)]) });
const origin = 'example.com/log', witnessName = 'example.com/witness', at = 1700000000;
// The tree of one entry, whose only hash is the root.
const root = createHash('sha256').update('entry').digest(), tree = { size: 1n, root };

const checkpointBy = (name, keyID) => {
  const context = { name, origin, start: 0n, end: 1n, root, timestamp: BigInt(at) };
  return `${origin}\n1\n${root.toString('base64')}\n\n` + cosignatureLine(context,
    signRaw(null, subtreeInput(context), privateKey), { publicKey, keyID, signatureLength: 4627, verify: verifyCosignature });
};
const note = checkpointBy(origin, mlDsa87C2spKeyID(origin, publicKey));

// `trapped` gets each trap of such a Proxy that runs.
const trapped = [];
const trapping = target => new Proxy(target, new Proxy({}, { get: (_, trap) => () => { trapped.push(trap); throw new Error(trap); } }));
const notSignals = () => [Object.create(AbortSignal.prototype), Object.create(AbortSignal.prototype, { aborted: { value: false } }),
  Object.create(new AbortController().signal),
  Object.create(trapping(AbortSignal.prototype)), { aborted: false }, new EventTarget(), null, undefined,
  'signal', () => {}, trapping(new AbortController().signal)];
const refused = (...allowed) => notSignals().filter(value => !allowed.includes(value));

async function withServer(action) {
  const seen = [];
  const server = createServer((request, response) => { seen.push(request.url); request.resume(); response.writeHead(404).end(); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { await action(`http://127.0.0.1:${server.address().port}`, seen); }
  finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

// Callbacks that note their use in `calls`.
function callbacks() {
  const calls = [], noted = (name, value) => () => { calls.push(name); return value; };
  return { calls, clock: noted('clock', at), readTile: noted('readTile', root), readFile: noted('readFile', null), onFinding: noted('onFinding') };
}

const policyAt = url => parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\n` +
  `witness w ${mlDsa87WitnessVerifierKey(witnessName, otherKey)} ${url}\nquorum none\n`));

// Each value is refused with `code`, and nothing is called or sent.
async function refuses(run, values, code, calls = [], seen = []) {
  for (const [i, value] of values.entries()) await assert.rejects(async () => run(value), { code }, String(i));
  assert.deepEqual({ calls, seen, trapped }, { calls: [], seen: [], trapped: [] });
}

test('real signals are recognized', () => {
  const fired = new AbortController();
  fired.abort();
  for (const signal of [new AbortController().signal, fired.signal, AbortSignal.timeout(60000),
    AbortSignal.any([new AbortController().signal]), AbortSignal.any([fired.signal])]) assert.equal(isAbortSignal(signal), true);
});

test('other values are not signals, and no trap of a Proxy runs', () => {
  for (const [i, value] of notSignals().entries()) assert.equal(isAbortSignal(value), false, String(i));
  assert.deepEqual(trapped, []);
});

test('a signal without its methods or with an own accessor is refused, and no accessor runs', () => {
  assert.equal(isAbortSignal(Object.setPrototypeOf(new AbortController().signal, null)), false);
  let reads = 0;
  const get = () => { reads++; return false; }, real = new AbortController().signal;
  assert.equal(isAbortSignal(Object.defineProperty(real, 'aborted', { get })), false);
  assert.equal(isAbortSignal(Object.defineProperty(new AbortController().signal, 'aborted', { value: 'own' })), true);
  // Any name counts, and a property that has only a setter too.
  for (const accessor of [{ get }, { set: () => { reads++; } }]) for (const key of ['other', Symbol('other'), 'reason'])
    assert.equal(isAbortSignal(Object.defineProperty(new AbortController().signal, key, accessor)), false, String(key));
  // An accessor in the place of an internal property, on an object and on a real signal.
  for (const key of Object.getOwnPropertySymbols(new AbortController().signal)) {
    assert.equal(isAbortSignal(Object.create(AbortSignal.prototype, { [key]: { get } })), false, String(key));
    const changed = new AbortController().signal;
    if (Reflect.defineProperty(changed, key, { get })) assert.equal(isAbortSignal(changed), false, String(key));
  }
  assert.equal(reads, 0);
});

test('checkLogFiles refuses what is not a signal, and accepts undefined', async () => {
  const { calls, ...store } = callbacks();
  const run = signal => checkLogFiles(tree, store, { signal });
  await refuses(run, refused(undefined), 'TLOG_FILES_SETTINGS', calls);
  await run(undefined);
  assert.ok(calls.includes('readFile'));
});

test('createTileReader refuses what is not a signal', async () => {
  const run = signal => createTileReader('http://127.0.0.1:1/', { signal });
  await refuses(run, refused(), 'TILE_READER_SETTINGS');
  run(new AbortController().signal);
});

test('the collectors refuse what is not a signal', () => withServer(async (url, seen) => {
  const policy = policyAt(url);
  for (const [code, collect] of [
    ['SUBTREE_COLLECT_SETTINGS', (settings) => collectSubtreeSignatures(note, policy, { start: 0n, end: 1n, ...settings })],
    ['WITNESS_COLLECT_SETTINGS', (settings) => collectWitnessLines(note, policy, settings)],
  ]) {
    const { calls, clock, readTile } = callbacks();
    const run = signal => collect({ clock, readTile, signal });
    await refuses(run, refused(), code, calls, seen);
    // The other arguments are good.
    await run(new AbortController().signal);
    assert.ok(calls.includes('clock'), code);
    seen.length = 0;
  }
}));

test('compareWitnessViews refuses what is not a signal in both places', () => withServer(async (url, seen) => {
  const policy = policyAt(url), { calls, clock, readTile } = callbacks();
  const run = settings => compareWitnessViews(note, policy,
    { prefixes: new Map([['w', url]]), clock, readTile, signal: new AbortController().signal, ...settings });
  await refuses(signal => run({ signal }), refused(), 'WITNESS_VIEWS_SETTINGS', calls, seen);
  await refuses(compareSignal => run({ compareSignal }), refused(undefined), 'WITNESS_VIEWS_SETTINGS', calls, seen);
  await run({ compareSignal: undefined });
  assert.equal(seen.length, 1);
}));

const addRequest = `old 0\n\n${note}`;
const subtreeRequest = encodeSubtreeRequest({ start: 0n, end: 1n, root, proof: [],
  checkpoint: checkpointBy(witnessName, mlDsa87KeyID(witnessName, publicKey)) });
const witness = { name: witnessName, publicKey, at };

// `answered` checks what a call gives after the server's 404.
for (const [code, send, answered] of [
  ['ADD_CHECKPOINT_SIGNAL', (url, options) => postAddCheckpoint(url, addRequest, witness, options),
    call => assert.rejects(call, { code: 'ADD_CHECKPOINT_HTTP_STATUS' })],
  ['SUBTREE_SIGNAL', (url, options) => postSignSubtree(url, subtreeRequest, witness, options),
    call => assert.rejects(call, { code: 'SUBTREE_HTTP_STATUS' })],
  ['MONITOR_SIGNAL', (url, options) => getMonitorCheckpoint(url, origin, { ...witness, publicKey: otherKey }, [{ name: origin, publicKey }], options),
    async call => assert.deepEqual(await call, { status: 404 })],
]) test(`${code}: a signal, undefined or null lets the request be sent`, () => withServer(async (url, seen) => {
  await refuses(signal => send(url, { signal }), refused(undefined, null), code, [], seen);
  for (const signal of [undefined, null, new AbortController().signal]) await answered(send(url, { signal }));
  assert.equal(seen.length, 3);
}));
