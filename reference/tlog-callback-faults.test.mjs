import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test, { after } from 'node:test';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { subtreeInput } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { runCase, thrownValues } from './tlog-callback-faults-fixtures.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { appendEntries } from './tlog-tiles.mjs';
import { maxMonitorCheckpointBytes } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('tlog-callback-faults');

test('the public key is that of the source vector', () => assert.equal(vector.keys.new.spkiHex, read('tlog-commit-publish-cause').keys.new.spkiHex));
assert.equal(vector.cases.length, 87);
for (const item of vector.cases) test(item.id, async () => {
  const { id, function: target, state, count, repeat, fault, ...answer } = item;
  assert.deepEqual(await runCase(vector, item), answer);
});

const at = 1700000300, origin = 'log.example/callback-faults-test', wname = 'witness.example/w1';
const log = generateKeyPairSync('ml-dsa-87'), witness = generateKeyPairSync('ml-dsa-87');
const signLog = input => sign(null, input, { key: log.privateKey, context: Buffer.alloc(0) });
const empty = { size: 0n, root: createHash('sha256').digest() };
const two = appendEntries(empty, [Buffer.from('one'), Buffer.from('two')], new Map());
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(BigInt(at));
const signature = signLog(subtreeInput({ name: origin, origin, start: 0n, end: two.size, root: two.root, timestamp: BigInt(at) }));
const note = `${origin}\n2\n${two.root.toString('base64')}\n\n\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, log.publicKey), stamp, signature]).toString('base64')}\n`;
const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}\nwitness w1 ${mlDsa87WitnessVerifierKey(wname, witness.publicKey)} http://127.0.0.1:1/\nquorum w1\n`));
const unused = what => () => assert.fail(`${what} is not used`);

// The first part of the path says how the server answers. `hang` never ends its body.
const server = createServer((request, response) => {
  request.resume();
  const mode = request.url.split('/')[1];
  if (mode === 'hang') { response.writeHead(200); response.write(origin); }
  else if (mode === 'long') response.end(Buffer.alloc(maxMonitorCheckpointBytes + 1, 0x61));
  else if (mode === 'binary') response.end(Buffer.from([0xff, 0xfe]));
  else { response.writeHead(404); response.end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
after(() => { server.closeAllConnections(); server.close(); });
const address = `http://127.0.0.1:${server.address().port}`;
const views = (mode, clock, signal) => compareWitnessViews(note, policy, { prefixes: new Map([['w1', `${address}/${mode}`]]), clock, readTile: unused('readTile'), signal });

for (const [label, repeat] of [['without repeat', undefined], ['with repeat', { previous: null }]]) test(`repeat is read once and first, ${label}`, async () => {
  const order = [], values = { origin, publicKey: log.publicKey, sign: unused('sign'), clock: () => at, attempts: 4, previousKey: undefined, record: undefined, repeat };
  const settings = Object.defineProperties({}, Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { get: () => { order.push(name); return value; } }])));
  const store = { read: async () => { throw new Error('disk'); }, readFile: unused('readFile'), replace: unused('replace'), writeFile: unused('writeFile'), publish: unused('publish') };
  await assert.rejects(commitAppend([Buffer.from('entry')], settings, store), { code: 'TLOG_COMMIT_READ' });
  assert.equal(order[0], 'repeat');
  assert.equal(order.filter(name => name === 'repeat').length, 1);
  assert.deepEqual(new Set(order), new Set(Object.keys(values)));
});

test('the methods of the files array of the state are not used', async () => {
  const used = [], files = [...two.files], written = new Map();
  for (const name of ['map', 'forEach', 'filter', Symbol.iterator])
    Object.defineProperty(files, name, { value: () => { used.push(name); throw new Error('the array was used'); } });
  let state = { size: two.size, root: two.root, files };
  const store = {
    read: async () => state,
    readFile: async path => written.get(path) ?? null,
    writeFile: async (path, bytes) => { written.set(path, bytes); return true; },
    replace: async (from, next) => {
      if (from.size !== state.size || !from.root.equals(state.root)) return false;
      state = next;
      return true;
    },
    publish: async () => true,
  };
  const answer = await commitAppend([Buffer.from('three')], { origin, publicKey: log.publicKey, sign: async input => signLog(input), clock: () => at }, store);
  assert.deepEqual([answer.size, answer.published, used], [3n, true, []]);
  for (const { path } of two.files) assert.ok(written.has(path), path);
});

test('a wrong state or file fails after the read, and nothing of the caller runs', async () => {
  const state = files => ({ size: two.size, root: two.root, files }), [first, ...rest] = two.files, ran = [];
  const wrong = {
    'a hole that the prototype of the array fills': () => state(Object.setPrototypeOf([, ...rest], Object.assign(Object.create(Array.prototype), { 0: first }))),
    'an object like an array': () => state({ ...two.files, length: two.files.length }),
    'a Proxy of the state': () => new Proxy(state([...two.files]), {}),
    'a path with own methods': () => state([{ path: { startsWith: () => { ran.push('startsWith'); return false; } }, bytes: first.bytes }, ...rest]),
    'bytes that only have a length': () => state([{ path: first.path, bytes: { byteLength: first.bytes.length } }, ...rest]),
  };
  for (const [label, make] of Object.entries(wrong)) for (const entries of [[], [Buffer.from('three')]]) {
    const store = { read: async () => make(), readFile: unused('readFile'), replace: unused('replace'), writeFile: unused('writeFile'), publish: unused('publish') };
    await assert.rejects(commitAppend(entries, { origin, publicKey: log.publicKey, sign: unused('sign'), clock: () => at }, store),
      error => error.code === 'TLOG_COMMIT_READ' && error.path === undefined, label);
  }
  assert.deepEqual(ran, []);
});

test('the length of the files is read once, also if a getter of an item changes the array', async () => {
  const run = async change => {
    const listed = () => {
      const files = [...two.files], [first] = files;
      return Object.defineProperty(files, 0, { get: () => { change(files); return first; } });
    };
    const calls = [], written = [], store = {
      read: async () => ({ size: two.size, root: two.root, files: listed() }),
      readFile: async path => two.files.find(file => file.path === path)?.bytes ?? null,
      replace: unused('replace'), writeFile: async path => { calls.push('writeFile'); written.push(path); return true; }, publish: async () => true,
    };
    const answer = await commitAppend([], { origin, publicKey: log.publicKey, sign: async input => signLog(input), clock: () => at }, store)
      .catch(error => { assert.deepEqual(calls, []); return error.code; });
    return typeof answer === 'string' ? answer : written;
  };
  assert.ok(two.files.length > 1);
  assert.equal(await run(files => { files.length = 1; }), 'TLOG_COMMIT_READ');
  // The added item is no file, and it is not read.
  assert.deepEqual(await run(files => { files.push(null); }), two.files.map(({ path }) => path));
});

let thenCalls = 0;
const clocks = [
  ...['error', 'frozen-error', 'error-with-own-members', 'text', 'zero', 'null', 'undefined', 'object-without-prototype'].flatMap(name => [
    [`throws ${name}`, () => { throw thrownValues[name](); }],
    [`rejects with ${name}`, () => Promise.reject(thrownValues[name]())],
  ]),
  ['gives an object with then', () => ({ then: () => { thenCalls++; assert.fail('then is not called'); } })],
  ['rejects a promise with an own then', () => Object.assign(Promise.reject(new Error('late')), { then: () => { thenCalls++; } })],
  ['gives a promise whose constructor getter throws', () => Object.defineProperty(Promise.resolve(at), 'constructor', { get: () => { throw new Error('constructor'); } })],
];

// A request with a valid log signature, so that only the clock stops it before the store.
const request = () => Buffer.from(`old 0\n\n${note}`);
const witnessSettings = clock => ({ name: wname, publicKey: witness.publicKey, clock, sign: unused('sign'), logKeys: name => [{ name, publicKey: log.publicKey }] });
const noStore = () => ({ read: unused('read'), replace: unused('replace'), publish: unused('publish') });
const signal = () => new AbortController().signal;

const functions = {
  publishCheckpoint: ['TLOG_PUBLISH_CLOCK', clock => publishCheckpoint(note, policy, { clock, largerTreeNotCompared: true }, { read: unused('read'), replace: unused('replace') })],
  collectSubtreeSignatures: ['SUBTREE_COLLECT_CLOCK', clock => collectSubtreeSignatures(note, policy, { start: 0n, end: 2n, clock, readTile: unused('readTile'), signal: signal() })],
  compareWitnessViews: ['WITNESS_VIEWS_CLOCK', clock => views('none', clock, signal())],
  commitAddCheckpoint: ['ADD_CHECKPOINT_POLICY', clock => commitAddCheckpoint(request(), witnessSettings(clock), noStore())],
  commitThenSign: ['ADD_CHECKPOINT_POLICY', clock => commitThenSign(request(), witnessSettings(clock), noStore())],
  collectWitnessLines: ['WITNESS_COLLECT_CLOCK', clock => collectWitnessLines(note, policy, { clock, readTile: unused('readTile'), signal: signal() })],
};

for (const [name, [code, call]] of Object.entries(functions)) test(`${name}: a clock that fails`, async () => {
  const unhandled = [], listener = reason => unhandled.push(reason);
  process.on('unhandledRejection', listener);
  try {
    for (const [label, clock] of clocks) {
      let asked = 0, thrown, caught;
      const run = call(() => { asked++; try { return clock(); } catch (error) { thrown = { error }; throw error; } });
      try { await run; } catch (error) { caught = { error }; }
      assert.ok(caught, label);
      // collectWitnessLines passes on what its clock throws. The code of assert.fail of an unused callback is another one.
      if (thrown && name === 'collectWitnessLines') assert.ok(Object.is(caught.error, thrown.error), label);
      else assert.equal(caught.error?.code, code, label);
      await new Promise(resolve => setImmediate(resolve));
      assert.ok(asked > 0, label);
      assert.deepEqual(unhandled, [], label);
    }
    assert.equal(thenCalls, 0);
  } finally { process.off('unhandledRejection', listener); }
});

// The code of the functions above does not come from the request: with a good clock it reaches the store.
for (const [name, commit] of Object.entries({ commitAddCheckpoint, commitThenSign })) test(`${name}: the request reaches the store with a good clock`, async () => {
  const store = { ...noStore(), read: async () => { throw new Error('disk'); } };
  await assert.rejects(commit(request(), witnessSettings(() => at), store), { code: 'ADD_CHECKPOINT_STORE' });
});

const monitor = (mode, signal) => getMonitorCheckpoint(`${address}/${mode}`, origin, { name: wname, publicKey: witness.publicKey, at },
  [{ name: origin, publicKey: log.publicKey }], { signal });

// Aborts when the status has arrived, so that the read of the body fails and not the request.
async function abortInBody(reason, call) {
  const controller = new AbortController(), real = globalThis.fetch;
  globalThis.fetch = async (...values) => {
    const response = await real(...values);
    setImmediate(() => controller.abort(reason));
    return response;
  };
  try { return await call(controller.signal); } finally { globalThis.fetch = real; }
}

// The second text of this code is one of a monitor.
const changing = () => { let count = 0; return { toString: () => count++ === 0 ? 'MINE' : 'MONITOR_X' }; };
const stopWith = code => Object.assign(new Error('stop'), { code });

const reasons = {
  'a code of a monitor': () => Object.assign(new Error('stop'), { code: 'MONITOR_X' }),
  'the code of a status': () => Object.assign(new Error('stop'), { code: 'MONITOR_HTTP_STATUS' }),
  'a code getter that throws': () => Object.defineProperty(new Error('stop'), 'code', { get: () => { throw new Error('code'); } }),
  'a code getter that throws null': () => Object.defineProperty(new Error('stop'), 'code', { get: () => { throw null; } }),
  'a code getter that throws a code': () => Object.defineProperty(new Error('stop'), 'code', { get: () => { throw { code: 'MONITOR_X' }; } }),
  'an object as the code': () => stopWith(changing()),
  'no code': () => new Error('stop'),
};

for (const [label, reason] of Object.entries(reasons)) test(`an abort in a body, with ${label}`, async () => {
  const answer = await abortInBody(reason(), signal => views('hang', () => at, signal));
  assert.deepEqual(answer.witnesses.map(({ result }) => result), ['WITNESS_ABORTED']);
  await assert.rejects(abortInBody(reason(), signal => monitor('hang', signal)),
    error => error.code === 'MONITOR_RESPONSE' && !String(error.cause).startsWith('MONITOR_'));
});

test('another code of a failed body is the cause, and only a text or a number', async () => {
  for (const [reason, cause] of [[Object.assign(new Error('stop'), { code: 'MINE' }), 'MINE'], [undefined, DOMException.ABORT_ERR], [stopWith({}), undefined], [stopWith(changing()), undefined]])
    await assert.rejects(abortInBody(reason, signal => monitor('hang', signal)), { code: 'MONITOR_RESPONSE', cause });
});

for (const [mode, label] of [['long', 'over the limit'], ['binary', 'that is not UTF-8']]) test(`a body ${label} is an answer of the witness`, async () => {
  const answer = await views(mode, () => at, signal());
  assert.deepEqual(answer.witnesses.map(({ result }) => result), ['MONITOR_RESPONSE']);
  await assert.rejects(monitor(mode, signal()), { code: 'MONITOR_RESPONSE' });
});
