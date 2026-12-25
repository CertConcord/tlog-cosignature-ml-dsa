import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mlDsa87C2spVerifierKey } from './c2sp-key-id.mjs';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { expectedOf, linesOf, runCase } from './tlog-commit-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { entriesFromTiles, removablePartialFiles, requiredEntryFiles } from './tlog-tiles.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('tlog-commit-removed-file'), removable = read('tlog-removable-files'), { origin, at } = vector;
const signatures = new Map(Object.entries(vector.lines).map(([id, { size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');

assert.equal(vector.cases.length, 36);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, notes } = await runCase(vector, item, signer);
  const published = notes.map(note => {
    const { size, root } = parseCheckpointEnvelope(note);
    return linesOf(vector, { size: String(size), rootHex: root.toString('hex') }, note);
  });
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.deepEqual({ ...outcome, published }, { answers: item.answers, events: item.events, published: item.published });
  assert.equal(expectedOf(outcome), item.expected);
});

assert.equal(removable.cases.length, 27);
for (const { id, size, paths, expected, removable: result } of removable.cases) test(id, () => {
  if (expected === 'VALID') assert.deepEqual(removablePartialFiles(BigInt(size), paths), result);
  else assert.throws(() => removablePartialFiles(BigInt(size), paths), { code: expected });
});

test('the size is a bigint and the list has no proxy', () => {
  for (const size of [undefined, null, 300, '300']) assert.throws(() => removablePartialFiles(size, []), { code: 'TLOG_TILES_RANGE' });
  for (const paths of [undefined, null, new Set(), new Proxy([], {}), Array(2)]) assert.throws(() => removablePartialFiles(300n, paths), { code: 'TLOG_TILES_INPUT' });
  const paths = Object.freeze(['tile/0/000', 'tile/0/000.p/5']);
  assert.deepEqual(removablePartialFiles(300n, paths), ['tile/0/000.p/5']);
});

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\nquorum none\n`));
const same = (a, b) => a === null || b === null ? a === b : a.size === b.size && a.root.equals(b.root);
const entriesOf = (name, count) => Array.from({ length: count }, (_, i) => Buffer.from(`${name}-${i}`));

// A log in memory. `pause` runs before each operation. A file never gets other bytes.
function openLog(pause = async () => {}) {
  const log = { state: null, files: new Map(), notes: [], published: 0n, stopped: false };
  const store = {
    read: async () => { await pause(); return log.state; },
    readFile: async path => { await pause(); return log.files.get(path) ?? null; },
    replace: async (previous, next) => { await pause(); return same(previous, log.state) && (log.state = next, true); },
    writeFile: async (path, bytes) => {
      await pause();
      const old = log.contents.get(path);
      assert.ok(!old || old.equals(bytes), path);
      log.contents.set(path, bytes);
      log.files.set(path, bytes);
      return true;
    },
    publish: async ({ size }, note) => {
      if (size < log.published) return false;
      log.published = size;
      log.notes.push(note);
      return true;
    },
  };
  log.contents = new Map();
  const sign = input => { if (log.stopped) throw new Error('stopped'); return signRaw(null, input, privateKey); };
  log.append = (name, count, attempts = 16) => commitAppend(entriesOf(name, count), { origin, publicKey, sign, clock: () => at, attempts }, store);
  log.remove = (size = log.published) => removablePartialFiles(size, [...log.files.keys()]).map(path => log.files.delete(path)).length;
  log.check = state => checkLogState(state, [log.notes.at(-1)], policy, store);
  log.entries = () => {
    const tree = parseCheckpointEnvelope(log.notes.at(-1)), { tiles, bundles } = requiredEntryFiles(tree.size, 0n, tree.size);
    return entriesFromTiles(tree, 0n, tree.size, new Map([...tiles, ...bundles].map(({ path }) => [path, log.files.get(path)]))).map(({ entry }) => String(entry));
  };
  return log;
}

test('appends that overlap succeed while partial files are removed', { timeout: 60000 }, async () => {
  let seed = 1, removed = 0;
  const random = count => (seed = seed * 48271 % 2147483647) % count;
  for (let round = 0; round < 60; round++) {
    let log = null;
    const pause = async () => {
      for (let i = random(6); i > 0; i--) await new Promise(resolve => setImmediate(resolve));
      removed += log.remove();
    };
    log = openLog(pause);
    const first = 1 + random(600);
    await log.append('first', first);
    const results = await Promise.all([log.append('a', 3), log.append('b', 300), log.append('c', 300)]);
    await log.append('last', 1);
    assert.equal(log.published, BigInt(first) + 604n);
    // Each result names the place of the entries of its call.
    const entries = log.entries();
    for (const [i, name] of ['a', 'b', 'c'].entries()) {
      const count = i === 0 ? 3 : 300, end = Number(results[i].size);
      assert.deepEqual(entries.slice(end - count, end), entriesOf(name, count).map(String));
    }
  }
  assert.ok(removed > 100, String(removed));
});

// The checkpoint of 250 is the last one that clients can read. The call that stored 300 has
// written its files and stopped before its signature. Then the state store goes back to 200.
const restored = async () => {
  const log = openLog();
  await log.append('a', 200);
  const backup = log.state;
  await log.append('b', 50);
  log.stopped = true;
  await assert.rejects(log.append('c', 50), { code: 'TLOG_COMMIT_SIGNER', entries: 'COMMITTED', size: 300n });
  log.stopped = false;
  assert.equal(log.published, 250n);
  assert.equal(log.state.size, 300n);
  return { log, backup };
};

test('files removed by the published size leave those that a restored log needs', async () => {
  const { log, backup } = await restored();
  assert.equal(log.remove(), 0);
  const { result, next } = await log.check(backup);
  assert.equal(result, 'BEHIND');
  assert.equal(next.size, 250n);
  log.state = next;
  // The entries of the lost state are appended again, as before.
  await log.append('c', 50);
  assert.equal(log.published, 300n);
  assert.equal(log.remove(), 4);
  assert.deepEqual(log.entries(), [...entriesOf('a', 200), ...entriesOf('b', 50), ...entriesOf('c', 50)].map(String));
  await log.append('d', 1);
});

test('files removed by the size of the state are missing after a restore', async () => {
  const { log, backup } = await restored();
  assert.equal(log.remove(log.state.size), 4);
  await assert.rejects(log.check(backup), { code: 'TLOG_TILES_MISSING', path: 'tile/0/000.p/250' });
});

// A client with an older checkpoint reads the full files in place of the removed ones.
test('an older checkpoint is readable with the full files', async () => {
  const log = openLog();
  await log.append('a', 250);
  const older = parseCheckpointEnvelope(log.notes[0]);
  await log.append('b', 50);
  assert.equal(log.remove(), 2);
  const { tiles, bundles } = requiredEntryFiles(older.size, 0n, 250n), full = path => path.replace(/\.p\/.*/, '');
  const given = new Map([...tiles, ...bundles].map(({ path }) => [log.files.has(path) ? path : full(path), log.files.get(path) ?? log.files.get(full(path))]));
  assert.deepEqual(entriesFromTiles(older, 0n, 250n, given).map(({ entry }) => String(entry)), entriesOf('a', 250).map(String));
});

test('a lost file is not waited for', async () => {
  const log = openLog();
  await log.append('a', 250);
  log.files.delete('tile/0/000.p/250');
  let reads = 0;
  const store = { read: async () => { reads++; return log.state; }, readFile: async path => log.files.get(path) ?? null };
  for (const name of ['replace', 'writeFile', 'publish']) store[name] = async () => assert.fail(name);
  await assert.rejects(commitAppend(entriesOf('b', 1), { origin, publicKey, sign: () => assert.fail('signed'), clock: () => at, attempts: 16 }, store),
    { code: 'TLOG_TILES_MISSING', path: 'tile/0/000.p/250', entries: 'NOT_COMMITTED' });
  assert.equal(reads, 2);
});
