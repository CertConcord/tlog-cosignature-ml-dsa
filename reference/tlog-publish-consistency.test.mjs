import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkPresent, presentCase } from './superseded-fixtures.mjs';
import { mlDsa87C2spVerifierKey } from './c2sp-key-id.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { treeOf } from './checkpoint-follow-fixtures.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { outcomeFields, runCase, textOf } from './tlog-publish-consistency-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-publish-consistency.json', import.meta.url)));
const flip = bytes => { const copy = Buffer.from(bytes); copy[31] ^= 1; return copy; };

for (const item of vector.cases) test(item.id, async () => {
  const expected = presentCase(item);
  const { outcome, evidence, policy, received } = await runCase(vector, item);
  checkPresent(item, outcome);
  assert.deepEqual(outcome, Object.fromEntries(outcomeFields.filter(field => field in expected).map(field => [field, expected[field]])));
  assert.equal(evidence !== null, expected.expected === 'TLOG_PUBLISH_FORK');
  if (evidence) {
    assert.equal(evidence.receivedNote, received);
    verifyInconsistency(evidence, policy);
    const wrong = evidence.computedRoot === null ? { computedRoot: Buffer.alloc(32) } : { computedRoot: flip(evidence.computedRoot) };
    assert.throws(() => verifyInconsistency({ ...evidence, ...wrong }, policy), { code: 'CHECKPOINT_FOLLOW_EVIDENCE' });
    for (const index of evidence.proof.keys())
      assert.throws(() => verifyInconsistency({ ...evidence, proof: evidence.proof.with(index, flip(evidence.proof[index])) }, policy), { code: 'CHECKPOINT_FOLLOW_EVIDENCE' });
  }
  // compareCheckpoints finds the same for the last pair that was compared.
  const compared = item.lost?.at(-1) ?? item.stored;
  if ((outcome.tileReads.length > 0 || evidence) && !outcome.expected.startsWith('KEPT') && !['tile', 'buffer', 'times'].some(field => field in item)) {
    const { result, evidence: other } = await compareCheckpoints(textOf(vector, compared), received, policy, { at: vector.at, readTile: path => treeOf(vector, item.note.checkpoint).read(path) });
    assert.equal(result, evidence ? 'INCONSISTENT' : 'NEWER');
    assert.deepEqual(evidence, other);
  }
});

test('readTile that is not a function is refused before the store is read', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger'), { policy, received } = await runCase(vector, item);
  let calls = 0;
  const store = { read: () => { calls++; return null; }, replace: () => { calls++; return true; } };
  for (const readTile of [null, 'tile', {}, true])
    await assert.rejects(publishCheckpoint(received, policy, { clock: () => vector.at, readTile }, store), { code: 'TLOG_PUBLISH_SETTINGS' });
  assert.equal(calls, 0);
  let stored = textOf(vector, item.stored);
  const open = { read: () => stored, replace: (previous, next) => { stored = next; return true; } };
  assert.equal((await publishCheckpoint(received, policy, { clock: () => vector.at, readTile: undefined, largerTreeNotCompared: true }, open)).published, true);
});

test('publication requires an explicit mode even for a first or equal checkpoint', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger');
  const { policy, received } = await runCase(vector, item);
  const readTile = () => assert.fail('unexpected tile read');
  const clock = () => vector.at;
  for (const previous of [null, received]) {
    const calls = [];
    const store = { read: () => { calls.push('read'); return previous; }, replace: () => { calls.push('replace'); return true; } };
    for (const mode of [{}, { largerTreeNotCompared: false }, { readTile, largerTreeNotCompared: true },
      { readTile: null, largerTreeNotCompared: true }, ...[null, 1, 'true', {}, () => true].flatMap(value => [
        { largerTreeNotCompared: value }, { readTile, largerTreeNotCompared: value },
      ])]) {
      await assert.rejects(publishCheckpoint(received, policy, { clock, ...mode }, store), { code: 'TLOG_PUBLISH_SETTINGS' });
    }
    assert.deepEqual(calls, []);
    for (const mode of [{ readTile }, { readTile, largerTreeNotCompared: false }, { largerTreeNotCompared: true }]) {
      const values = { clock, maxFutureSkew: 30, attempts: 4, readTile: undefined, largerTreeNotCompared: undefined, ...mode };
      const settings = {}, reads = [];
      for (const [key, value] of Object.entries(values)) Object.defineProperty(settings, key, { get: () => { reads.push(key); return value; } });
      assert.deepEqual(await publishCheckpoint(received, policy, settings, store),
        { checkpoint: received, published: true, quorumMet: true, comparedWithStored: false });
      assert.deepEqual(reads.sort(), Object.keys(values).sort());
      assert.deepEqual(calls.splice(0), previous === null ? ['read', 'replace'] : ['read']);
    }
  }
});

for (const [id, compared] of [
  ['larger', true], ['smaller', false], ['same-tree', false], ['kept-for-its-quorum', false],
  ['after-the-empty-tree', false], ['fork-without-tiles', false], ['lost-to-the-same-tree', true],
  ['lost-to-a-larger-tree', false], ['clock-goes-back-and-the-stored-quorum-is-kept', true],
  ['larger-without-a-quorum-on-both-sides', true], ['lost-to-another-size', true], ['lost-after-the-first-was-compared', true],
]) test(`comparedWithStored for ${id}`, async () => {
  const item = vector.cases.find(entry => entry.id === `tlog-publish-consistency-${id}`);
  const { outcome, comparedWithStored } = await runCase(vector, item);
  assert.equal(outcome.expected, item.expected);
  assert.equal(comparedWithStored, compared);
});

test('a refused write followed by a quorum decision does not report the earlier comparison', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-clock-goes-back-by-the-skew');
  const { outcome, comparedWithStored } = await runCase(vector, { ...item, lost: [item.stored],
    times: [vector.at, vector.at, vector.at, vector.at - 31] });
  assert.equal(outcome.expected, 'KEPT_UNMET');
  assert.deepEqual(outcome.storeCalls, ['read', 'replace', 'read']);
  assert.deepEqual(outcome.tileReads, item.tileReads);
  assert.equal(comparedWithStored, false);
});

test('a reader that answers with promises can use one buffer, and one tile is read at a time', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger-with-three-levels'), { policy, received } = await runCase(vector, item);
  let stored = textOf(vector, item.stored), open = 0, most = 0;
  const store = { read: () => stored, replace: (previous, next) => { stored = next; return true; } };
  const shared = Buffer.alloc(256 * 32);
  const readTile = async path => {
    most = Math.max(most, ++open);
    await new Promise(resolve => setImmediate(resolve));
    open--;
    const bytes = treeOf(vector, item.note.checkpoint).read(path);
    shared.fill(0);
    bytes.copy(shared);
    return shared.subarray(0, bytes.length);
  };
  assert.equal((await publishCheckpoint(received, policy, { clock: () => vector.at, readTile }, store)).published, true);
  assert.equal(most, 1);
});

const threeLevels = 'tlog-publish-consistency-larger-with-three-levels';
// Publishes with tiles that `give` makes from the right bytes, and returns the result or the error.
async function publishWith(give, id = threeLevels) {
  const item = vector.cases.find(entry => entry.id === id), { policy, received } = await runCase(vector, item);
  let stored = textOf(vector, item.stored), writes = 0;
  const store = { read: () => stored, replace: (previous, next) => { writes++; stored = next; return true; } };
  const readTile = path => give(treeOf(vector, item.note.checkpoint).read(path));
  try { return { ...await publishCheckpoint(received, policy, { clock: () => vector.at, readTile }, store), writes }; } catch (error) { return { ...error, writes }; }
}

for (const [name, answer] of [['at once', bytes => { queueMicrotask(() => bytes.fill(0)); return bytes; }], ['with promises', async bytes => bytes]])
  test(`a reader that answers ${name} can use one Uint8Array for all tiles`, async () => {
    const shared = new Uint8Array(256 * 32);
    const { published, writes } = await publishWith(bytes => { shared.fill(0); shared.set(bytes); return answer(shared.subarray(0, bytes.length)); });
    assert.deepEqual([published, writes], [true, 1]);
  });

test('a length property of a tile is not looked at', async () => {
  let looks = 0;
  const { published, writes } = await publishWith(bytes => Object.defineProperty(bytes, 'length', { get: () => { looks++; return 0; } }));
  assert.deepEqual([published, writes, looks], [true, 1, 0]);
});

test('a value that is not a tile of the right length is a tile fault', async () => {
  const id = 'tlog-publish-consistency-larger', fault = { code: 'TLOG_PUBLISH_TILE', fault: 'TLOG_TILES_LENGTH', path: 'tile/0/000.p/5', writes: 0 };
  // One element for each byte. Buffer.from would take the right bytes from it.
  assert.deepEqual(await publishWith(bytes => Object.setPrototypeOf(Uint16Array.from(bytes), Buffer.prototype), id), fault);
  for (const extra of [1, 32]) for (const give of [bytes => bytes, async bytes => bytes])
    assert.deepEqual(await publishWith(bytes => give(Buffer.concat([bytes, Buffer.alloc(extra)])), id), fault);
});

test('maxFutureSkew applies to the check after the tiles too', async () => {
  // The witness line has a time 31 seconds after the first two answers of the clock.
  const { policy } = await runCase(vector, vector.cases[0]), times = [vector.at, vector.at];
  const received = textOf(vector, { checkpoint: 'n5', lines: ['log-n5', 'w1-n5-future'] });
  for (const [last, maxFutureSkew, quorumMet] of [[30, 0, false], [31, 0, true], [1, 30, true], [0, 30, false]]) {
    let stored = textOf(vector, { checkpoint: 'n3', lines: ['log-n3'] }), calls = 0;
    const store = { read: () => stored, replace: (previous, next) => { stored = next; return true; } };
    const settings = { clock: () => times[calls++] ?? vector.at + last, maxFutureSkew, readTile: path => treeOf(vector, 'n5').read(path) };
    const result = await publishCheckpoint(received, policy, settings, store);
    assert.deepEqual([result.published, result.quorumMet, calls], [true, quorumMet, 3]);
  }
});

test('a Proxy in the place of a tile is a tile fault, and none of its code runs', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger'), { policy, received } = await runCase(vector, item);
  const bytes = treeOf(vector, item.note.checkpoint).read(item.tileReads[0]), traps = [];
  const wrap = target => new Proxy(target, new Proxy({}, { get: (_, name) => { traps.push(name); } }));
  const inner = wrap(bytes), promise = Promise.resolve(inner);
  // A promise that resolves to the Proxy has looked at it before the function gets it.
  traps.length = 0;
  for (const given of [inner, promise, wrap(Promise.resolve(bytes))]) {
    let writes = 0;
    const store = { read: () => textOf(vector, item.stored), replace: () => { writes++; return true; } };
    await assert.rejects(publishCheckpoint(received, policy, { clock: () => vector.at, readTile: () => given }, store),
      error => { assert.deepEqual({ ...error }, { code: 'TLOG_PUBLISH_TILE', fault: 'TLOG_TILES_LENGTH', path: item.tileReads[0] }); return true; });
    assert.deepEqual([traps, writes], [[], 0]);
  }
});

test('a reader that fails when its signal fires ends the reads', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger-with-three-levels'), { policy, received } = await runCase(vector, item);
  // The signal fires while the second tile is read, or after it was given.
  for (const [when, given] of [['during', 1], ['after', 2]]) {
    const abort = new AbortController(), asked = [];
    let served = 0;
    const store = { read: () => textOf(vector, item.stored), replace: () => assert.fail('the store is written') };
    const readTile = async path => {
      abort.signal.throwIfAborted();
      asked.push(path);
      await new Promise(resolve => setImmediate(resolve));
      if (asked.length === 2 && when === 'during') abort.abort();
      abort.signal.throwIfAborted();
      served++;
      if (asked.length === 2) queueMicrotask(() => abort.abort());
      return treeOf(vector, item.note.checkpoint).read(path);
    };
    let calls = 0;
    await assert.rejects(publishCheckpoint(received, policy, { clock: () => vector.at, readTile: path => { calls++; return readTile(path); } }, store),
      error => { assert.deepEqual({ ...error }, { code: 'TLOG_PUBLISH_TILE', path: item.tileReads[given] }); return true; });
    assert.deepEqual([asked, served, calls], [item.tileReads.slice(0, 2), given, given + 1]);
  }
});

// A log whose state store is restored from an old copy adds other entries in the place of
// those that are published. commitAppend has written the files before it publishes, so its
// readFile is also the reader of publishCheckpoint.
test('a log with an old state does not publish the fork', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), origin = 'log.example/restored', at = vector.at;
  const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\nquorum none\n`));
  const files = new Map();
  let state = null, published = null;
  const readFile = async path => files.get(path) ?? null;
  const store = {
    read: async () => state, readFile, replace: async (previous, next) => { state = next; return true; },
    writeFile: async (path, bytes) => { files.set(path, bytes); return true; },
    publish: async (_, checkpoint) => {
      try {
        return (await publishCheckpoint(checkpoint, policy, { clock: () => at, readTile: readFile },
          { read: () => published, replace: (previous, next) => { published = next; return true; } })).published;
      } catch (error) { failures.push(error.code); throw error; }
    },
  };
  const failures = [], settings = { origin, publicKey, clock: () => at, sign: input => sign(null, input, { key: privateKey, context: Buffer.alloc(0) }) };
  const append = (...texts) => commitAppend(texts.map(text => Buffer.from(text)), settings, store);
  await append('a', 'b');
  const old = state, oldFiles = new Map(files);
  await append('c');
  const last = published;
  state = old;
  files.clear();
  for (const [path, bytes] of oldFiles) files.set(path, bytes);
  await assert.rejects(append('x', 'y'), { code: 'TLOG_COMMIT_PUBLISH' });
  assert.deepEqual([failures, published], [['TLOG_PUBLISH_FORK'], last]);
});

test('each attempt reports its own comparison', async () => {
  const find = id => vector.cases.find(entry => entry.id === `tlog-publish-consistency-${id}`);
  // The second attempt finds no stored checkpoint, so it compares nothing.
  const removed = await runCase(vector, { ...find('larger'), lost: [null] });
  assert.deepEqual(removed.outcome.storeCalls, ['read', 'replace', 'read', 'replace']);
  assert.equal(removed.comparedWithStored, false);
  // The comparison with a stored tree of size zero is reused, and reads no tile either time.
  const empty = find('after-the-empty-tree'), again = await runCase(vector, { ...empty, lost: [empty.stored] });
  assert.deepEqual(again.outcome.storeCalls, ['read', 'replace', 'read', 'replace']);
  assert.deepEqual(again.outcome.tileReads, []);
  assert.equal(again.comparedWithStored, false);
});

test('the settings are read once for all attempts, and false selects no mode', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger');
  const { policy, received } = await runCase(vector, item);
  let stored = textOf(vector, item.stored), writes = 0;
  const reads = { readTile: 0, largerTreeNotCompared: 0 };
  const readTile = async path => treeOf(vector, item.tree ?? item.note.checkpoint).read(path);
  const settings = { clock: () => vector.at,
    get readTile() { reads.readTile++; return readTile; },
    get largerTreeNotCompared() { reads.largerTreeNotCompared++; return false; } };
  const store = { read: () => stored, replace: (previous, next) => { if (writes++ === 0) return false; stored = next; return true; } };
  assert.equal((await publishCheckpoint(received, policy, settings, store)).comparedWithStored, true);
  assert.equal(writes, 2);
  assert.deepEqual(reads, { readTile: 1, largerTreeNotCompared: 1 });
});

test('a refused choice reads no method of the store', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-publish-consistency-larger');
  const { policy, received } = await runCase(vector, item);
  const reads = [], store = { get read() { reads.push('read'); return () => null; }, get replace() { reads.push('replace'); return () => true; } };
  const readTile = () => assert.fail('unexpected tile read');
  for (const mode of [{}, { readTile, largerTreeNotCompared: true }, { largerTreeNotCompared: 1 }, { readTile: null, largerTreeNotCompared: true }]) {
    await assert.rejects(publishCheckpoint(received, policy, { clock: () => vector.at, ...mode }, store), { code: 'TLOG_PUBLISH_SETTINGS' });
  }
  assert.deepEqual(reads, []);
});
