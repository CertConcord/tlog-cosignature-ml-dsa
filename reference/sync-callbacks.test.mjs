import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { cosignatureLine, processAddCheckpoint, processAddCheckpointBytes, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { thrownValues } from './tlog-commit-publish-cause-fixtures.mjs';
import { encodeSubtreeRequest } from './transport.mjs';
import { checkWitnessState } from './witness-restore.mjs';

const origin = 'log.example/sync-callbacks', name = 'witness.example/w1', at = 1700000000;
const [log, witness, old] = Array.from({ length: 3 }, () => generateKeyPairSync('ml-dsa-87'));
const root = createHash('sha256').update('entry').digest(), emptyRoot = createHash('sha256').digest();
const signWith = pair => input => signRaw(null, input, pair.privateKey);
const noteBy = (signer, keyID, pair) => {
  const context = { name: signer, origin, start: 0n, end: 1n, root, timestamp: BigInt(at) };
  return `${origin}\n1\n${root.toString('base64')}\n\n` + cosignatureLine(context, signWith(pair)(subtreeInput(context)),
    { publicKey: pair.publicKey, keyID, signatureLength: 4627, verify: verifyCosignature });
};
const note = noteBy(origin, mlDsa87C2spKeyID(origin, log.publicKey), log), witnessed = noteBy(name, mlDsa87KeyID(name, witness.publicKey), witness);
const addRequest = `old 0\n\n${note}`;
// The key of the checkpoint line signs a subtree, so the old signer needs a line of the old key.
const subtreeRequest = used => encodeSubtreeRequest({ start: 0n, end: 1n, root, proof: [],
  checkpoint: used.oldSign === right.oldSign ? witnessed : noteBy(name, mlDsa87KeyID(name, old.publicKey), old) });

// The right callbacks. A place replaces one of them.
const right = { logKeys: () => [{ name: origin, publicKey: log.publicKey }], latest: () => ({ size: 0n, root: emptyRoot, timestamp: 0n }),
  sign: signWith(witness), oldSign: signWith(old), originKnown: () => true, lookup: () => note };
const settings = ({ oldSign, ...rest }) => ({ name, publicKey: witness.publicKey, at, clock: () => at, ...rest,
  ...(oldSign !== right.oldSign && { previousKey: { publicKey: old.publicKey, sign: oldSign } }) });
const writes = [];
const store = () => {
  let record = null;
  return { read: async () => record, replace: async (_, previous, next) => { writes.push('replace'); record = { ...next, monitorNote: next.monitorNote ?? note }; return true; }, publish: async () => { writes.push('publish'); return true; } };
};
const functions = {
  processAddCheckpoint: used => processAddCheckpoint(addRequest, settings(used)),
  processAddCheckpointBytes: used => processAddCheckpointBytes(Buffer.from(addRequest), settings(used)),
  commitAddCheckpoint: used => commitAddCheckpoint(Buffer.from(addRequest), settings(used), store()),
  commitThenSign: used => commitThenSign(Buffer.from(addRequest), settings(used), store()),
  processSignSubtree: used => processSignSubtree(subtreeRequest(used), settings(used)),
  processSignSubtreeBytes: used => processSignSubtreeBytes(Buffer.from(subtreeRequest(used)), settings(used)),
  processMonitorCheckpoint: used => processMonitorCheckpoint(`${'0'.repeat(64)}/checkpoint`, used.lookup),
  checkWitnessState: used => checkWitnessState(null, [witnessed], { name, publicKey: witness.publicKey, logKeys: used.logKeys }, { readTile: () => null }),
};
const POLICY = 'ADD_CHECKPOINT_POLICY', SIGNATURE = 'ADD_CHECKPOINT_SIGNER_SIGNATURE';
// The error for a wrong value, and that for a callback that throws if the thrown value does not go on.
const places = [
  ...['processAddCheckpoint', 'processAddCheckpointBytes'].flatMap(target => [[target, 'logKeys', POLICY], [target, 'latest', POLICY], [target, 'sign', SIGNATURE], [target, 'oldSign', SIGNATURE]]),
  ['commitAddCheckpoint', 'logKeys', POLICY], ['commitAddCheckpoint', 'sign', SIGNATURE], ['commitAddCheckpoint', 'oldSign', SIGNATURE],
  ['commitThenSign', 'logKeys', POLICY],
  ...['processSignSubtree', 'processSignSubtreeBytes'].flatMap(target => [[target, 'originKnown', 'SUBTREE_POLICY'], [target, 'sign', 'SUBTREE_SIGNATURE_LENGTH'], [target, 'oldSign', 'SUBTREE_SIGNATURE_LENGTH']]),
  ['processMonitorCheckpoint', 'lookup', 'MONITOR_POLICY'],
  ['checkWitnessState', 'logKeys', 'WITNESS_RESTORE_SETTINGS', 'WITNESS_RESTORE_SETTINGS'],
];

// Gives what the call threw, as { error }, and the rejections that nobody took up.
async function outcomeOf(target, member, callback) {
  const unhandled = [], listener = reason => unhandled.push(reason);
  let calls = 0, thrown, answer;
  process.on('unhandledRejection', listener);
  try {
    try { answer = await functions[target]({ ...right, [member]: (...values) => { calls++; return callback(...values); } }); } catch (error) { thrown = { error }; }
    await new Promise(resolve => setImmediate(resolve));
  } finally { process.off('unhandledRejection', listener); }
  assert.ok(calls > 0, 'the callback was not called');
  return { answer, thrown, unhandled };
}

const ran = [];
const watched = promise => Object.defineProperties(promise, Object.fromEntries(['size', 'root', 'timestamp', 'length', 'then'].map(key => [key, { get: () => { ran.push(key); } }])));
const withMembers = (promise, value) => Object.assign(promise, typeof value === 'object' ? value : {});
const wrong = good => ({
  'a promise that is rejected': () => Promise.reject(new Error('late')),
  'a promise that is rejected with undefined': () => Promise.reject(undefined),
  'an async function that throws': async () => { throw new Error('late'); },
  'a promise with the right value': async (...values) => good(...values),
  'a promise whose value has a then method that rejects': () => {
    const value = {}, promise = Promise.resolve(value);
    value.then = (_, reject) => reject(new Error('late'));
    return promise;
  },
  'a promise with the members of the right value': (...values) => withMembers(Promise.resolve(), good(...values)),
  'a rejected promise with the members of the right value': (...values) => withMembers(Promise.reject(new Error('late')), good(...values)),
  'a rejected promise without a prototype': () => Object.setPrototypeOf(Promise.reject(new Error('late')), null),
  'a promise whose members are watched': () => watched(Promise.reject(new Error('late'))),
  'a promise whose constructor throws': () => Object.defineProperty(Promise.resolve(), 'constructor', { get: () => { throw new Error('constructor'); } }),
  'an object with only a then method': () => ({ then: () => { ran.push('then'); } }),
});

for (const [target, member, code, codeOfThrown] of places) {
  test(`${target}: a wrong value of ${member}`, async () => {
    for (const [label, callback] of Object.entries(wrong(right[member]))) {
      const { thrown, unhandled } = await outcomeOf(target, member, callback);
      assert.equal(thrown?.error?.code, code, label);
      assert.deepEqual([unhandled, ran, writes], [[], [], []], label);
    }
    const control = await outcomeOf(target, member, (...values) => right[member](...values));
    assert.equal(control.thrown, undefined);
    if (target === 'checkWitnessState') assert.equal(control.answer.result, 'BEHIND');
    else assert.equal(control.answer.status, 200);
    writes.length = 0;
  });

  test(`${target}: ${member} throws`, async () => {
    for (const [label, make] of Object.entries(thrownValues)) {
      const value = make(), { thrown } = await outcomeOf(target, member, () => { throw value; });
      assert.ok(thrown, label);
      if (codeOfThrown) assert.equal(thrown.error.code, codeOfThrown, label);
      else assert.ok(Object.is(thrown.error, value), label);
    }
  });
}

test('the rejection of a promise whose constructor throws stays unhandled', () => {
  // In a process of its own, because the test runner counts such a rejection as a failure.
  const count = change => execFileSync(process.execPath, ['--input-type=module', '-e', `
    import { syncValue } from ${JSON.stringify(new URL('./sync-value.mjs', import.meta.url).href)};
    let count = 0;
    process.on('unhandledRejection', () => count++);
    const promise = Promise.reject(new Error('late'));
    ${change}
    if (syncValue(promise) !== undefined) throw new Error('a promise is given back');
    setImmediate(() => console.log(count));`], { encoding: 'utf8' }).trim();
  assert.equal(count(''), '0');
  assert.equal(count("Object.defineProperty(promise, 'constructor', { get() { throw new Error('constructor'); } });"), '1');
});

test('a state that also has a then method, or the prototype of a promise, is no promise', async () => {
  for (const state of [{ ...right.latest(), then: () => { ran.push('then'); } }, Object.assign(Object.create(Promise.prototype), right.latest())])
    assert.equal((await outcomeOf('processAddCheckpoint', 'latest', () => state)).answer.status, 200);
  assert.deepEqual(ran, []);
});

test('commitThenSign waits for its signers', async () => {
  for (const member of ['sign', 'oldSign']) {
    const good = await outcomeOf('commitThenSign', member, async input => right[member](input));
    assert.equal(good.answer.status, 200);
    writes.length = 0;
    for (const callback of [async () => { throw new Error('late'); }, () => { throw new Error('now'); }]) {
      const { thrown, unhandled } = await outcomeOf('commitThenSign', member, callback);
      assert.equal(thrown.error.code, 'ADD_CHECKPOINT_SIGNER');
      // The state is stored before the signers are called, and the note is not published.
      assert.deepEqual([unhandled, writes], [[], ['replace']]);
      writes.length = 0;
    }
  }
});

// Each call in the modules of a function that the module neither declares nor imports, in the order of the text:
// AWAIT  a function of the caller whose promise is awaited at the call;
// PASSED one whose value or promise goes on by contract to the code around the call, which awaits it;
// SYNC   a synchronous one, whose result goes through syncValue;
// OWN    a function of this component that is a parameter, a member or a local variable.
// A new call that the search sees fails the test until it is listed here. The search reads text, not
// scopes. It does not see a call by a name that the same file also imports or declares, a call with a
// space before the parenthesis, or a call of a member of an object other than `methods`, `store` and
// `settings`.
const AWAIT = 'AWAIT', PASSED = 'PASSED', SYNC = 'SYNC', OWN = 'OWN';
const listed = {
  'add-checkpoint-client.mjs': [['verifyWitness', OWN]],
  'add-checkpoint-commit.mjs': [['read', AWAIT], ['exchange', OWN], ['replace', AWAIT], ['sign', AWAIT], ['publish', AWAIT]],
  'add-checkpoint.mjs': [['verifyMlDsa', OWN], ['verifySignature', OWN], ['next', OWN], ['sign', SYNC], ['logKeys', SYNC], ['latest', SYNC], ['lookup', SYNC]],
  'checkpoint-follow.mjs': [['readTile', AWAIT], ['readTile', PASSED]],
  'clock.mjs': [['clock', SYNC]],
  'http.mjs': [['originKnown', SYNC], ['signInput', SYNC], ['verify', OWN]],
  'monitor-client.mjs': [['verifyWitness', OWN]],
  'quorum-intersection.mjs': [['accept', OWN]],
  'subtree-collect.mjs': [['reject', OWN], ['stop', OWN], ['readTile', AWAIT]],
  'tile-client.mjs': [['parse', OWN], ['format', OWN]],
  'tlog-commit.mjs': [['read', AWAIT], ['readFile', AWAIT], ['writeFile', AWAIT], ['replace', AWAIT], ['sign', AWAIT], ['record', AWAIT], ['methods.replace', AWAIT], ['methods.publish', AWAIT]],
  'tlog-files.mjs': [['readFile', PASSED], ['onFinding', AWAIT], ['fits', OWN], ['fits', OWN]],
  'tlog-policy.mjs': [['verifyWitness', OWN]],
  'tlog-proof-renewal.mjs': [['verify', OWN], ['readTile', PASSED], ['readTile', PASSED], ['read', OWN]],
  'tlog-publish.mjs': [['readTile', PASSED], ['read', AWAIT], ['replace', AWAIT]],
  'tlog-restore.mjs': [['readFile', AWAIT]],
  'tlog-tiles.mjs': [['hashOf', OWN], ['hashOf', OWN], ['hashOf', OWN], ['hashOf', OWN]],
  'transport.mjs': [['verifyWitness', OWN]],
  'witness-collect.mjs': [['reject', OWN], ['stop', OWN], ['readTile', PASSED]],
  'witness-restore.mjs': [['logKeys', SYNC], ['readTile', AWAIT]],
  'witness-views.mjs': [['readTile', PASSED]],
};
const words = new Set('if for while switch catch return typeof await throw function async of in super import'.split(' '));

function outsideCalls(text) {
  const code = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/ \/\/ .*$/gm, ''), known = new Set(words);
  for (const [, names] of code.matchAll(/import \{([^}]*)\}/g)) for (const item of names.split(',')) known.add(item.trim().split(' as ').pop());
  for (const [, declared] of code.matchAll(/function\*? (\w+)\s*\(/g)) known.add(declared);
  for (const [, declared] of code.matchAll(/(?:const|let) (\w+)\s*=\s*(?:async )?(?:\([^()]*(?:\([^()]*\)[^()]*)*\)|\w+)\s*=>/g)) known.add(declared);
  return [...code.matchAll(/(?<![\w$'`]|(?<!\.\.)\.|new |async )((?:methods|store|settings)\??\.)?([a-zA-Z_$][\w$]*)(?:\?\.)?\(/g)]
    .filter(([, object, called]) => object || !known.has(called) && !(called in globalThis))
    .map(match => [(match[1] ?? '') + match[2], code.slice(code.lastIndexOf('\n', match.index) + 1, match.index)]);
}

test('each call of a function of the caller is listed, and a synchronous one goes through syncValue', () => {
  const folder = new URL('./', import.meta.url), found = {}, direct = [];
  for (const file of readdirSync(folder).filter(file => file.endsWith('.mjs') && !/\.test\.|fixtures/.test(file)).sort()) {
    const calls = outsideCalls(readFileSync(new URL(file, folder), 'utf8'));
    if (calls.length === 0) continue;
    found[file] = calls.map(([called]) => called);
    for (const [i, [called, before]] of calls.entries()) {
      const kind = listed[file]?.[i]?.[1];
      if (kind === SYNC !== before.endsWith('syncValue(') || kind !== OWN && kind === AWAIT !== before.endsWith('await ')) direct.push(`${file} ${called}`);
    }
  }
  assert.deepEqual(found, Object.fromEntries(Object.entries(listed).map(([file, calls]) => [file, calls.map(([called]) => called)])));
  assert.deepEqual(direct, []);
  // The search sees new names, also of a member and next to a declared one.
  assert.deepEqual(outsideCalls('const own = () => 1;\nfunction f(ask, store) { own(); ask(1); ask?.(3); [...ask(5)]; return store.fetchAll(2) ?? store.other?.(); }').map(([called]) => called), ['ask', 'ask', 'ask', 'store.fetchAll', 'store.other']);
});
