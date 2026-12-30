import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { createServer } from 'node:http';
import test from 'node:test';
import { types as utilTypes } from 'node:util';
import { cosignatureLine, processAddCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { collectWitnessLines } from './witness-collect.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), other = generateKeyPairSync('ml-dsa-87');
const origin = 'example.com/log', at = 1700000000;
const base = { origin, publicKey, sign: async input => signRaw(null, input, privateKey), clock: () => at };

// A log in memory. `store` and `settings` replace parts of one call.
function openLog() {
  const log = { state: null, files: new Map() };
  log.store = {
    read: async () => log.state,
    readFile: async path => log.files.get(path) ?? null,
    replace: async (previous, next) => (log.state?.size ?? null) === (previous?.size ?? null) && (log.state = next, true),
    writeFile: async (path, bytes) => { log.files.set(path, bytes); return true; },
    publish: async () => true,
  };
  log.append = (texts, { store, settings } = {}) =>
    commitAppend(texts.map(text => Buffer.from(text)), { ...base, ...settings }, { ...log.store, ...store });
  return log;
}

async function rejection(promise) {
  try { await promise; } catch (error) { return error; }
  assert.fail('no error');
}

const throwing = value => () => { throw value; };
const rejecting = value => () => Promise.reject(value);

// `ran` gets each piece of code of a thrown value that runs.
const ran = [];
const thrownValues = () => [
  new Error('boom'), 'text', 7, 7n, false, Symbol('s'), () => {}, null, undefined, { a: 1 },
  Object.freeze(new Error('frozen')),
  { code: 'MINE', message: 'MINE', entries: 'MINE', cause: 'MINE', size: 'MINE', previous: 'MINE' },
  Object.defineProperties({}, Object.fromEntries(['code', 'message', 'name', 'cause', 'entries', 'size', 'previous', 'toString', 'toJSON']
    .map(key => [key, { get: () => { ran.push(key); return key; } }]))),
  new Proxy({}, new Proxy({}, { get: (_, trap) => () => { ran.push(trap); throw new Error(trap); } })),
];
// The stack is left out: its accessor is not a fact about a change.
const shape = value => value === null || typeof value !== 'object' || utilTypes.isProxy(value) ? null : {
  prototype: Object.getPrototypeOf(value), frozen: Object.isFrozen(value),
  members: Reflect.ownKeys(value).filter(key => key !== 'stack').map(key => [key, Object.getOwnPropertyDescriptor(value, key)]),
};

test('what `publish` throws is the cause, and it stays as it was', async () => {
  for (const fail of [throwing, rejecting]) for (const [i, value] of thrownValues().entries()) {
    const before = shape(value);
    const error = await rejection(openLog().append(['a'], { store: { publish: fail(value) } }));
    assert.ok(error instanceof Error, String(i));
    assert.equal(error.code, 'TLOG_COMMIT_PUBLISH', String(i));
    assert.equal(error.message, 'TLOG_COMMIT_PUBLISH', String(i));
    assert.ok(Object.hasOwn(error, 'cause'), String(i));
    assert.ok(Object.is(error.cause, value), String(i));
    assert.deepEqual(shape(value), before, String(i));
  }
  assert.deepEqual(ran, []);
});

test('an answer of `publish` that is not a boolean is an error without a cause', async () => {
  for (const value of [1, 0, 'true', undefined, null, {}]) for (const publish of [() => value, async () => value]) {
    const error = await rejection(openLog().append(['a'], { store: { publish } }));
    assert.equal(error.code, 'TLOG_COMMIT_PUBLISH', String(value));
    assert.equal(error.message, 'TLOG_COMMIT_PUBLISH', String(value));
    assert.equal('cause' in error, false, String(value));
  }
});

test('the publish error says whether the entries were added', async () => {
  const added = (error, size) => {
    assert.equal(error.code, 'TLOG_COMMIT_PUBLISH');
    assert.equal(error.entries, 'COMMITTED');
    assert.equal(error.size, size);
    assert.equal('previous' in error, false);
  };
  for (const publish of [throwing(new Error('boom')), () => 1]) {
    const log = openLog(), failing = { store: { publish } };
    await log.append(['old']);
    let recorded;
    added(await rejection(log.append(['a', 'b'], { ...failing, settings: { record: previous => { recorded = previous; return true; } } })), 3n);
    const empty = await rejection(log.append([], failing));
    assert.equal(empty.code, 'TLOG_COMMIT_PUBLISH');
    assert.equal(empty.entries, 'NOT_COMMITTED');
    assert.equal('size' in empty, false);
    assert.equal('previous' in empty, false);
    // A repeated call that finds its entries, and one that adds them.
    added(await rejection(log.append(['a', 'b'], { ...failing, settings: { repeat: { previous: recorded } } })), 3n);
    const { size, root } = log.state;
    added(await rejection(log.append(['c'], { ...failing, settings: { repeat: { previous: { size, root } } } })), 4n);
  }
});

test('no error of another callback is given to the caller', async () => {
  const secret = new Error('secret');
  const check = async (options, code, label) => {
    const log = openLog();
    await log.append(['old']);
    const error = await rejection(log.append(['a'], options(log)));
    assert.equal(error.code, code, label);
    assert.equal('cause' in error, false, label);
    assert.ok(Reflect.ownKeys(error).every(key => error[key] !== secret), label);
  };
  for (const fail of [throwing(secret), rejecting(secret)]) {
    for (const [name, code] of [['read', 'READ'], ['readFile', 'READ'], ['replace', 'STORE'], ['writeFile', 'FILE']])
      await check(() => ({ store: { [name]: fail } }), `TLOG_COMMIT_${code}`, name);
    for (const [name, code] of [['record', 'RECORD'], ['sign', 'SIGNER']])
      await check(() => ({ settings: { [name]: fail } }), `TLOG_COMMIT_${code}`, name);
    await check(() => ({ settings: { previousKey: { publicKey: other.publicKey, sign: fail } } }), 'TLOG_COMMIT_SIGNER', 'previousKey');
    // The state is read again before and after the signature.
    for (const failed of [1, 2]) await check(log => {
      let reads = 0;
      return { store: { read: () => reads++ === failed ? fail() : log.state } };
    }, 'TLOG_COMMIT_READ', `read ${failed}`);
  }
  await check(() => ({ settings: { clock: throwing(secret) } }), 'TLOG_COMMIT_CLOCK', 'clock');
});

test('whatever `clock` throws, the entries are in the log', async () => {
  for (const [i, value] of thrownValues().entries()) {
    const before = shape(value);
    const error = await rejection(openLog().append(['a'], { settings: { clock: throwing(value) } }));
    assert.equal(error.code, 'TLOG_COMMIT_CLOCK', String(i));
    assert.equal(error.entries, 'COMMITTED', String(i));
    assert.equal(error.size, 1n, String(i));
    assert.equal('cause' in error, false, String(i));
    assert.deepEqual(shape(value), before, String(i));
  }
  assert.deepEqual(ran, []);
});

test('a published fork is reported with its evidence and stays unreplaced', async () => {
  const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\nquorum none\n`));
  let published = null, received;
  const shared = { read: async () => published, replace: async (previous, next) => previous === published && (published = next, true) };
  const publisher = log => ({ store: { publish: async (_, note) => {
    received = note;
    return (await publishCheckpoint(note, policy, { clock: () => at, readTile: log.store.readFile }, shared)).published;
  } } });
  const first = openLog(), fork = openLog();
  await first.append(['a'], publisher(first));
  const stored = published;
  assert.equal(stored, received);
  for (const entries of [['b', 'c'], []]) {
    const error = await rejection(fork.append(entries, publisher(fork)));
    assert.equal(error.code, 'TLOG_COMMIT_PUBLISH');
    assert.equal(error.cause.code, 'TLOG_PUBLISH_FORK');
    // A program that writes the whole error writes the cause too.
    assert.ok(Object.keys(error).includes('cause') && Object.keys(error.cause).includes('evidence'));
    assert.equal(error.cause.evidence.storedNote, stored);
    assert.equal(error.cause.evidence.receivedNote, received);
    verifyInconsistency(error.cause.evidence, policy);
    assert.equal(published, stored);
  }
});

const witnessName = 'example.com/witness';
const cosigned = (note, time = at) => {
  const [, size, root] = note.split('\n');
  const context = { name: witnessName, origin, start: 0n, end: BigInt(size), root: Buffer.from(root, 'base64'), timestamp: BigInt(time) };
  return note + cosignatureLine(context, signRaw(null, subtreeInput(context), other.privateKey),
    { publicKey: other.publicKey, keyID: mlDsa87KeyID(witnessName, other.publicKey), signatureLength: 4627, verify: verifyCosignature });
};
const witnessPolicy = (url = '') => parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\n` +
  `witness w ${mlDsa87WitnessVerifierKey(witnessName, other.publicKey)}${url && ` ${url}`}\nquorum w\n`));

// The published checkpoint of one tree, and a log that continues another one.
async function forked(policy, quorum) {
  const first = (await openLog().append(['a'])).checkpoint, log = openLog();
  const shared = { published: quorum ? cosigned(first) : first };
  const store = { read: async () => shared.published, replace: async (previous, next) => previous === shared.published && (shared.published = next, true) };
  const publish = async note => (await publishCheckpoint(note, policy, { clock: () => at, readTile: log.store.readFile }, store)).published;
  return { log, shared, publish, append: texts => log.append(texts, { store: { publish: (_, note) => publish(note) } }) };
}

test('with a witness quorum, the first call finds a fork of the same size, and a larger one unless only the published checkpoint has a quorum', async () => {
  const policy = witnessPolicy();
  for (const [quorum, texts, code] of [[true, ['x'], 'TLOG_PUBLISH_ROOT'], [false, ['x'], 'TLOG_PUBLISH_ROOT'], [false, ['x', 'y'], 'TLOG_PUBLISH_FORK'], [true, ['x', 'y'], null]]) {
    const { shared, append } = await forked(policy, quorum), stored = shared.published;
    if (code) assert.equal((await rejection(append(texts))).cause.code, code);
    else assert.equal((await append(texts)).published, false);
    assert.equal(shared.published, stored);
  }
});

test('a fork with the line of a witness that breaks its rules and signs both trees is found by the later call', async () => {
  const policy = witnessPolicy(), { shared, publish, append } = await forked(policy, true), stored = shared.published;
  const error = await rejection(publish(cosigned((await append(['x', 'y'])).checkpoint)));
  assert.equal(error.code, 'TLOG_PUBLISH_FORK');
  verifyInconsistency(error.evidence, policy);
  assert.equal(shared.published, stored);
});

// Collects at a witness that keeps its rules, has signed the tree `latest`, and signs with `sign`.
async function collectAt(latest, sign, prepare) {
  const seen = [];
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const { status, body, contentType } = processAddCheckpoint(Buffer.concat(chunks).toString(), { name: witnessName, publicKey: other.publicKey, at,
      logKeys: () => [{ name: origin, publicKey }], latest: () => latest, sign });
    seen.push(status);
    response.writeHead(status, contentType ? { 'content-type': contentType } : {}).end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const policy = witnessPolicy(`http://127.0.0.1:${server.address().port}`), { log, checkpoint, ...rest } = await prepare(policy);
    const result = await collectWitnessLines(checkpoint, policy,
      { clock: () => at, readTile: log.store.readFile, signal: new AbortController().signal });
    return { seen, ...result, ...rest };
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
const treeOf = (note, size = BigInt(note.split('\n')[1])) => ({ size, root: Buffer.from(note.split('\n')[2], 'base64'), timestamp: BigInt(at) });
const noSign = () => assert.fail('the witness signs a fork');
const published = (await openLog().append(['a'])).checkpoint;

test('a witness that keeps its rules refuses the fork with 422, and publishCheckpoint reports no fork', async () => {
  const { seen, note, quorumMet, witnesses, shared, publish } = await collectAt(treeOf(published), noSign, async policy => {
    const { log, append, ...rest } = await forked(policy, true);
    return { log, ...rest, checkpoint: (await append(['x', 'y'])).checkpoint };
  });
  assert.deepEqual(seen, [409, 422]);
  assert.equal(quorumMet, false);
  assert.equal(witnesses[0].status, 422);
  const stored = shared.published;
  assert.equal(await publish(note), false);
  assert.equal(shared.published, stored);
});

test('the same witness signs a larger tree that continues the published one', async () => {
  const { seen, quorumMet } = await collectAt(treeOf(published), input => signRaw(null, input, other.privateKey), async () => {
    const log = openLog();
    assert.equal((await log.append(['a'])).checkpoint.split('\n')[2], published.split('\n')[2]);
    return { log, checkpoint: (await log.append(['y'])).checkpoint };
  });
  assert.deepEqual(seen, [409, 200]);
  assert.equal(quorumMet, true);
});

test('a witness that has signed a larger tree gives WITNESS_AHEAD without a comparison', async () => {
  const { seen, quorumMet, witnesses } = await collectAt(treeOf(published, 5n), noSign, async policy => {
    const { log, append } = await forked(policy, true);
    return { log, checkpoint: (await append(['x', 'y'])).checkpoint };
  });
  assert.deepEqual(seen, [409]);
  assert.equal(quorumMet, false);
  assert.equal(witnesses[0].result, 'WITNESS_AHEAD');
});

test('a smaller fork, and a larger one below a quorum that comes with time, give no error and are not compared', async () => {
  const policy = witnessPolicy(), log = openLog(), readTile = () => assert.fail('compared');
  const larger = (await openLog().append(['a', 'b', 'c'])).checkpoint, { checkpoint } = await log.append(['x', 'y']);
  for (const stored of [larger, cosigned(larger), cosigned(published, at + 1000)]) {
    const store = { read: async () => stored, replace: () => assert.fail('replaced') };
    assert.equal((await publishCheckpoint(checkpoint, policy, { clock: () => at, readTile }, store)).published, false);
  }
});

test('with largerTreeNotCompared a larger fork replaces the published checkpoint', async () => {
  const { checkpoint } = await openLog().append(['x', 'y']);
  let stored = published;
  const store = { read: async () => stored, replace: async (_, next) => (stored = next, true) };
  assert.equal((await publishCheckpoint(checkpoint, witnessPolicy(), { clock: () => at, largerTreeNotCompared: true }, store)).published, true);
  assert.equal(stored, checkpoint);
});
