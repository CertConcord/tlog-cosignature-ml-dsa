import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as signRaw } from 'node:crypto';
import test from 'node:test';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { cosignatureLine } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { appendEntries, requiredAppendFiles } from './tlog-tiles.mjs';

const origin = 'log.example/stored-files', name = 'witness.example/w1', at = 1700000000;
const [log, witness] = [generateKeyPairSync('ml-dsa-87'), generateKeyPairSync('ml-dsa-87')];
const signWith = pair => input => signRaw(null, input, pair.privateKey);
const settings = { origin, publicKey: log.publicKey, sign: signWith(log), clock: () => at };
const empty = { size: 0n, root: createHash('sha256').digest() };
const entries = (from, to) => Array.from({ length: to - from }, (_, i) => Buffer.from(`entry ${from + i}`));

// The state of a log that stopped after it had stored the append from `from` to `to`.
function stopped(from, to) {
  const first = appendEntries(empty, entries(0, from), new Map()), published = new Map(first.files.map(({ path, bytes }) => [path, bytes]));
  const { tiles, bundles } = requiredAppendFiles(first.size);
  const next = appendEntries(first, entries(from, to), new Map([...tiles, ...bundles].map(({ path }) => [path, published.get(path)])));
  return { published, state: { size: next.size, root: next.root, files: next.files.map(({ path, bytes }) => ({ path, bytes: Buffer.from(bytes) })) } };
}
async function finish({ published, state }, added = [], options = {}) {
  const calls = [];
  const store = {
    read: async () => { calls.push('read'); return state; },
    replace: async (_, next) => { calls.push('replace'); state = next; return true; },
    readFile: async path => { calls.push('readFile'); return published.get(path) ?? null; },
    writeFile: async (path, bytes) => { calls.push('writeFile ' + path); published.set(path, bytes); return true; },
    publish: async () => true,
  };
  try { return { calls, answer: await commitAppend(added, { ...settings, ...options }, store) }; } catch (error) { return { calls, error }; }
}

for (const [from, to] of [[0, 5], [3, 5], [0, 256], [250, 256], [300, 310], [256, 300], [300, 900], [0, 1000]]) test(`a wrong stored file is not written: ${from} to ${to}`, async () => {
  const good = stopped(from, to), { calls, answer } = await finish(good);
  assert.equal(answer.size, BigInt(to));
  assert.deepEqual(calls.slice(0, good.state.files.length + 2), ['read', ...good.state.files.map(({ path }) => 'writeFile ' + path), 'replace']);
  for (const [i, { path, bytes }] of good.state.files.entries()) for (const [at, code] of [[0, 'first'], [bytes.length - 1, 'last'], [undefined, 'short'], [undefined, 'long']]) {
    const log = stopped(from, to), file = log.state.files[i];
    if (code === 'short') file.bytes = file.bytes.subarray(0, -1);
    else if (code === 'long') file.bytes = Buffer.concat([file.bytes, Buffer.alloc(32)]);
    else file.bytes[at] ^= 1;
    const { calls, error } = await finish(log);
    assert.match(error?.code ?? 'no error', /^TLOG_TILES_(ROOT|ENTRY_HASH|ENTRIES|LENGTH)$/, `${path} ${code}`);
    assert.equal(error.entries, 'NOT_COMMITTED');
    assert.deepEqual(calls, ['read'], `${path} ${code}`);
  }
});

test('the error names the file', async () => {
  for (const [path, code, index] of [['tile/entries/001', 'TLOG_TILES_ENTRY_HASH', 511n], ['tile/0/001', 'TLOG_TILES_ROOT'], ['tile/0/002', 'TLOG_TILES_ROOT']]) {
    const log = stopped(300, 900), file = log.state.files.find(item => item.path === path);
    file.bytes[file.bytes.length - 1] ^= 1;
    const { error } = await finish(log);
    assert.deepEqual([error.code, error.path, error.index], [code, path, index]);
  }
});

test('the error names the lower file if the tile above it is wrong', async () => {
  const log = stopped(300, 900);
  // The state has no partial tile of level 0, so the root is not compared.
  log.state.files = log.state.files.filter(({ path }) => path !== 'tile/0/003.p/132');
  log.state.files.find(({ path }) => path === 'tile/1/000.p/3').bytes[95] ^= 1;
  const { calls, error } = await finish(log);
  assert.deepEqual([error?.code, error?.path, calls], ['TLOG_TILES_ROOT', 'tile/0/002', ['read']]);
});

test('sizes at a full tile of level 1', async () => {
  for (const [from, to] of [[65530, 65536], [65530, 65540], [65536, 65540]]) {
    const good = stopped(from, to), wrong = { published: new Map(good.published), state: { ...good.state, files: good.state.files.map(file => ({ ...file })) } };
    assert.equal((await finish(good)).answer?.size, BigInt(to));
    for (const file of wrong.state.files) {
      const { bytes } = file;
      file.bytes = Buffer.from(bytes);
      file.bytes[bytes.length - 1] ^= 1;
      const { calls, error } = await finish(wrong);
      assert.match(error?.code ?? 'no error', /^TLOG_TILES_(ROOT|ENTRY_HASH)$/, file.path);
      assert.deepEqual(calls, ['read'], file.path);
      file.bytes = bytes;
    }
  }
});

test('a repeated call that finds a wrong stored file does not know its entries', async () => {
  const log = stopped(300, 900);
  log.state.files[0].bytes[5] ^= 1;
  const previous = { size: 300n, root: appendEntries(empty, entries(0, 300), new Map()).root };
  const { calls, error } = await finish(log, entries(300, 900), { repeat: { previous } });
  assert.deepEqual([error?.code, error?.entries, error?.previous, calls], ['TLOG_TILES_ENTRY_HASH', 'UNKNOWN', previous, ['read']]);
});

test('a stored file that is not one of the tree is not written', async () => {
  const other = bytes => ({ bytes });
  for (const [path, { bytes }] of [
    ['tile/0/001.p/53', other(Buffer.alloc(32 * 53))], ['tile/0/001', other(Buffer.alloc(8192))], ['tile/0/002.p/1', other(Buffer.alloc(32))],
    ['tile/1/000.p/2', other(Buffer.alloc(64))], ['tile/2/000.p/1', other(Buffer.alloc(32))], ['tile/entries/001.p/1', other(Buffer.alloc(2))],
    ['tile/entries/002.p/1', other(Buffer.alloc(2))], ['tile/0/001.p/54', null], ['tile/entries/001.p/54', null],
  ].map(([path, value]) => [path, value ?? stopped(300, 310).state.files.find(item => item.path === path)])) {
    const log = stopped(300, 310);
    log.state.files.push({ path, bytes });
    const { calls, error } = await finish(log);
    assert.deepEqual([error?.code, error?.path], ['TLOG_TILES_UNREQUESTED', path]);
    assert.deepEqual(calls, ['read']);
  }
  // The partial tile of a smaller size in place of the right one.
  const narrow = stopped(300, 310), tile = narrow.state.files.find(item => item.path === 'tile/0/001.p/54');
  Object.assign(tile, { path: 'tile/0/001.p/53', bytes: tile.bytes.subarray(0, 32 * 53) });
  narrow.state.files = [tile];
  const refused = await finish(narrow);
  assert.deepEqual([refused.error?.code, refused.error?.path, refused.calls], ['TLOG_TILES_UNREQUESTED', tile.path, ['read']]);
  const { calls, error } = await finish({ published: new Map(), state: { ...empty, files: [{ path: 'tile/0/000.p/1', bytes: Buffer.alloc(32) }] } });
  assert.deepEqual([error?.code, calls], ['TLOG_TILES_UNREQUESTED', ['read']]);
});

test('a state can have a part of its files, and the others are not needed for the check', async () => {
  const count = stopped(300, 900).state.files.length;
  for (let left = 0; left < count; left++) {
    const log = stopped(300, 900), [file] = log.state.files.splice(left, 1);
    log.published.set(file.path, file.bytes);
    const { answer, error } = await finish(log);
    assert.equal(error, undefined, file.path);
    assert.equal(answer.size, 900n);
  }
});

test('each method of a witness store is read once and called on the store', async () => {
  const context = { name: origin, origin, start: 0n, end: 1n, root: createHash('sha256').update('entry').digest(), timestamp: BigInt(at) };
  const request = Buffer.from(`old 0\n\n${origin}\n1\n${context.root.toString('base64')}\n\n` + cosignatureLine(context, signWith(log)(subtreeInput(context)),
    { publicKey: log.publicKey, keyID: mlDsa87C2spKeyID(origin, log.publicKey), signatureLength: 4627, verify: verifyCosignature }));
  const options = { name, publicKey: witness.publicKey, logKeys: () => [{ name: origin, publicKey: log.publicKey }], sign: signWith(witness), clock: () => at };
  for (const [call, names] of [[commitAddCheckpoint, ['read', 'replace']], [commitThenSign, ['read', 'replace', 'publish']]]) {
    const reads = [], make = missing => {
      let record = null;
      const methods = { read: async () => record, replace: async (_, previous, next) => { record = next; return true; }, publish: async () => true }, store = {};
      for (const key of names) Object.defineProperty(store, key, { get() {
        reads.push(key);
        return key === missing ? undefined : function (...values) { assert.equal(this, store); return methods[key](...values); };
      } });
      return store;
    };
    assert.equal((await call(request, options, make())).status, 200);
    assert.deepEqual(reads.sort(), [...names].sort());
    for (const missing of names) await assert.rejects(call(request, options, make(missing)), { code: 'ADD_CHECKPOINT_POLICY' });
    for (const store of [undefined, null, {}]) await assert.rejects(call(request, options, store), { code: 'ADD_CHECKPOINT_POLICY' });
  }
});

// A line can count later if the clock can still reach it: at most 2^53 - 1 and maxFutureSkew.
test('a published checkpoint is kept for a line that can count at the last time of the clock', async () => {
  const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}\nwitness w ${mlDsa87WitnessVerifierKey(name, witness.publicKey)}\nquorum w\n`));
  const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
  const leaves = entries(0, 2).map(entry => hash(Buffer.from([0]), entry)), rootOf = size => size === 1n ? leaves[0] : hash(Buffer.from([1]), ...leaves);
  const line = (signer, keyID, pair, size, timestamp) => {
    const context = { name: signer, origin, start: 0n, end: size, root: rootOf(size), timestamp };
    return cosignatureLine(context, signWith(pair)(subtreeInput(context)), { publicKey: pair.publicKey, keyID, signatureLength: 4627, verify: verifyCosignature });
  };
  const noteOf = (size, time) => `${origin}\n${size}\n${rootOf(size).toString('base64')}\n\n` +
    line(origin, mlDsa87C2spKeyID(origin, log.publicKey), log, size, BigInt(at)) + (time === null ? '' : line(name, mlDsa87KeyID(name, witness.publicKey), witness, size, time));
  const last = BigInt(Number.MAX_SAFE_INTEGER), next = noteOf(2n, null);
  for (const [maxFutureSkew, time, kept] of [[0, last, true], [0, last + 1n, false], [30, last + 30n, true], [30, last + 31n, false], [30, 0xffffffffffffffffn, false]]) {
    let stored = noteOf(1n, time);
    const first = stored, store = { read: async () => stored, replace: async (_, text) => { stored = text; return true; } };
    const { published, quorumMet } = await publishCheckpoint(next, policy, { clock: () => at, maxFutureSkew }, store);
    assert.deepEqual([published, quorumMet, stored], [!kept, false, kept ? first : next], `${maxFutureSkew} ${time}`);
  }
  // A larger one that will have its quorum sooner does not have it yet.
  let stored = noteOf(1n, BigInt(at) + 1000n);
  const store = { read: async () => stored, replace: async (_, text) => { stored = text; return true; } };
  const { published } = await publishCheckpoint(noteOf(2n, BigInt(at) + 31n), policy, { clock: () => at, maxFutureSkew: 30 }, store);
  assert.equal(published, false);
  // The clock goes back while the tile is read, so the larger one has lost its quorum.
  for (const [maxFutureSkew, time, kept] of [[0, last, true], [0, last + 1n, false], [30, last + 30n, true], [30, last + 31n, false]]) {
    const first = noteOf(1n, time), larger = noteOf(2n, BigInt(at + maxFutureSkew + 10)), times = [at + 10, at + 10, at];
    stored = first;
    const result = await publishCheckpoint(larger, policy, { clock: () => times.shift(), maxFutureSkew, readTile: () => Buffer.concat(leaves) }, store);
    assert.deepEqual([result.published, result.quorumMet, stored, times], [!kept, false, kept ? first : larger, []], `after the tile ${maxFutureSkew} ${time}`);
  }
});

// 63 log keys and two witnesses have one line more than a note can have. Only the line of the first
// witness of the policy is left then.
test('a joined note does not have its quorum later than the stored one', async () => {
  const logs = [log, ...Array.from({ length: 62 }, () => generateKeyPairSync('ml-dsa-87'))], [other, third, fourth] = Array.from({ length: 3 }, () => generateKeyPairSync('ml-dsa-87'));
  const second = 'witness.example/w2', thirdName = 'witness.example/w3', fourthName = 'witness.example/w4';
  const root = createHash('sha256').update('root').digest(), last = BigInt(Number.MAX_SAFE_INTEGER);
  const line = (signer, keyID, pair, timestamp) => {
    const context = { name: signer, origin, start: 0n, end: 1n, root, timestamp };
    return cosignatureLine(context, signWith(pair)(subtreeInput(context)), { publicKey: pair.publicKey, keyID, signatureLength: 4627, verify: verifyCosignature });
  };
  const bodyOf = keys => `${origin}\n1\n${root.toString('base64')}\n\n` + keys.map(pair => line(origin, mlDsa87C2spKeyID(origin, pair.publicKey), pair, BigInt(at))).join('');
  const policyOf = (keys, threshold = 'any') => parseTlogPolicy(Buffer.from(keys.map(pair => `log ${mlDsa87C2spVerifierKey(origin, pair.publicKey)}\n`).join('') +
    [[name, witness], [second, other], [thirdName, third], [fourthName, fourth]].map(([signer, pair], i) => `witness w${i} ${mlDsa87WitnessVerifierKey(signer, pair.publicKey)}\n`).join('') + `group g ${threshold} w0 w1 w2 w3\nquorum g\n`));
  const lineOf = (signer, pair, time) => line(signer, mlDsa87KeyID(signer, pair.publicKey), pair, time);
  const publish = async (first, next, policy) => {
    let stored = first;
    const store = { read: async () => stored, replace: async (_, text) => { stored = text; return true; } };
    const { published, quorumMet } = await publishCheckpoint(next, policy, { clock: () => at, maxFutureSkew: 30 }, store);
    return [published, quorumMet, stored === first];
  };
  const now = BigInt(at), far = now + 1000n;
  for (const [old, time, kept, met] of [
    [now, far, true, true], [now + 30n, last + 30n, true, true], [now + 31n, far, true, false], [now + 31n, now + 32n, true, false], [far, last + 31n, true, false],
    [now + 31n, now + 31n, false, false], [far, now + 31n, false, false], [last + 31n, far, false, false], [now + 31n, now, false, true], [now, now, false, true],
  ]) {
    const body = bodyOf(logs), result = await publish(body + lineOf(second, other, old), body + lineOf(name, witness, time), policyOf(logs));
    assert.deepEqual(result, [!kept, met, kept], `${old} ${time}`);
  }
  // The stored note has two lines, and the one that is reached first is the later one in the policy.
  const some = logs.slice(1), body = bodyOf(some);
  assert.deepEqual(await publish(body + lineOf(second, other, far) + lineOf(thirdName, third, now + 31n), body + lineOf(name, witness, now + 40n), policyOf(some)), [false, false, true]);
  // Two of four: the first time of a line is not yet that of the quorum.
  const fewer = logs.slice(2), start = bodyOf(fewer), limit = now + 30n;
  for (const [time, kept] of [[limit + 11n, true], [limit + 10n, false]]) assert.deepEqual(await publish(
    start + lineOf(second, other, limit + 20n) + lineOf(thirdName, third, limit + 10n) + lineOf(fourthName, fourth, limit + 10n),
    start + lineOf(name, witness, time), policyOf(fewer, 2)), [!kept, false, kept], `two of four ${time}`);
});
