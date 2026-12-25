import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { emptyTreeHash, verifyConsistency } from './consistency.mjs';
import { subtreeInput } from './extension.mjs';
import { mlDsa87C2spVerifierKey } from './c2sp-key-id.mjs';
import { commitAppend, maxAppendAttempts } from './tlog-commit.mjs';
import { callEntries, expectedOf, oldEntries, publicKeyOf, runCase } from './tlog-commit-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { appendEntries, consistencyProofFromTiles, entriesFromTiles, requiredEntryFiles, requiredTiles } from './tlog-tiles.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-commit.json', import.meta.url)));
const publicKey = publicKeyOf(vector.key), origin = vector.origin;
const signatures = new Map(Object.entries(vector.checkpoints).map(([id, { size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = input => signatures.get(Buffer.from(input).toString('hex')) ?? assert.fail('unplanned signature input');
const pick = (files, wanted) => new Map(wanted.map(({ path }) => [path, files.get(path)]));
const readTree = (tree, files) => {
  const { tiles, bundles } = requiredEntryFiles(tree.size, 0n, tree.size);
  return entriesFromTiles(tree, 0n, tree.size, pick(files, [...tiles, ...bundles])).map(({ entry }) => entry.toString());
};
const signedTrees = events => events.filter(event => event.split(' ')[1] === 'sign').map(event => {
  const { size, rootHex } = vector.checkpoints[event.split(' ')[2]];
  return { size: BigInt(size), root: Buffer.from(rootHex, 'hex') };
});

assert.equal(vector.cases.length, 76);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, files } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) {
    const id = Object.keys(vector.checkpoints).find(name => vector.checkpoints[name].text === answer.checkpoint);
    answer.checkpoint = id;
  }
  assert.deepEqual(outcome, { answers: item.answers, events: item.events });
  assert.equal(expectedOf(outcome), item.expected);
  // Each path has one content, and each signed tree can be read from the files.
  const contents = new Map();
  for (const [, kind, path, hash] of outcome.events.map(event => event.split(' '))) if (kind === 'write') {
    assert.equal(contents.get(path) ?? hash, hash, path);
    contents.set(path, hash);
  }
  // Only a larger state that is stored after the read of step 5 lets the key sign a smaller size.
  const sizes = signedTrees(outcome.events).map(({ size }) => size);
  assert.equal(sizes.some((size, i) => i > 0 && size < sizes[i - 1]), item.id === 'tlog-commit-larger-state-between-the-read-and-the-signature');
  const trees = signedTrees(outcome.events).sort((a, b) => Number(a.size - b.size));
  for (const [i, tree] of trees.entries()) {
    assert.equal(readTree(tree, files).length, Number(tree.size));
    if (i === 0) continue;
    const { oldRoot, proof } = consistencyProofFromTiles(tree, trees[i - 1].size, pick(files, requiredTiles(tree.size, 0n, trees[i - 1].size)));
    assert.deepEqual(oldRoot, trees[i - 1].root);
    assert.ok(verifyConsistency(trees[i - 1].size, tree.size, oldRoot, tree.root, proof));
  }
});

// The entries that each call adds, counted in the largest state of the case.
test('the entries of a call are in the state exactly if its answer says so', async () => {
  const unknown = new Set();
  for (const item of vector.cases.filter(({ steps }) => !steps.includes('outside'))) {
    const { outcome } = await runCase(vector, item, signer);
    const last = outcome.events.filter(event => event.split(' ')[1] === 'replace').at(-1)?.split(' ');
    const size = last ? Number(last[2]) : item.initial ?? 0;
    const ids = Object.keys(item.calls), choices = ids.filter(id => ['UNKNOWN', undefined].includes(outcome.answers[id] === null ? undefined : outcome.answers[id].entries ?? 'COMMITTED'));
    const certain = ids.filter(id => !choices.includes(id) && (outcome.answers[id].entries ?? 'COMMITTED') === 'COMMITTED');
    const sum = list => list.reduce((total, id) => total + item.calls[id].count, item.initial ?? 0);
    // A stopped call and an unknown result leave both possible.
    const possible = new Set(Array.from({ length: 2 ** choices.length }, (_, bits) => sum([...certain, ...choices.filter((_, i) => bits >> i & 1)])));
    assert.ok(possible.has(size), item.id);
    if (choices.length === 0) assert.equal(size, sum(certain), item.id);
    for (const [id, answer] of Object.entries(outcome.answers)) if (answer?.entries === 'UNKNOWN') unknown.add(size > sum(certain.concat(choices.filter(other => other !== id))));
  }
  assert.deepEqual([...unknown].sort(), [false, true]);
});

test('the entries of the calls follow the old ones in the order of the states', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-commit-three-calls');
  const { files, outcome } = await runCase(vector, item, signer);
  const tree = signedTrees(outcome.events).at(-1), expected = [...oldEntries(vector, item), ...['c', 'a', 'b'].flatMap(id => callEntries(vector, item, id))];
  assert.equal(tree.size, 306n);
  assert.deepEqual(readTree(tree, files), expected.map(String));
  assert.deepEqual(tree.root, treeHash(expected.map(leafHash)));
});

test('a losing call writes no file of its own', async () => {
  const item = vector.cases.find(({ id }) => id === 'tlog-commit-loser-with-one-attempt');
  const { files } = await runCase(vector, item, signer), old = appendEntries({ size: 0n, root: emptyTreeHash }, oldEntries(vector, item), new Map());
  const { tiles, bundles } = requiredEntryFiles(300n, 0n, 300n), oldFiles = new Map(old.files.map(({ path, bytes }) => [path, bytes]));
  const own = id => appendEntries(old, callEntries(vector, item, id), pick(oldFiles, [...tiles, ...bundles].filter(({ width }) => width < 256))).files;
  const [winner, loser] = [own('a'), own('b')];
  // Both calls would write the same paths with other bytes.
  assert.deepEqual(winner.map(({ path }) => path), loser.map(({ path }) => path));
  for (const [i, { path, bytes }] of winner.entries()) {
    assert.notDeepEqual(bytes, loser[i].bytes);
    assert.deepEqual(files.get(path), bytes);
  }
});

const memory = () => {
  const store = { state: null, files: new Map(), calls: [], checkpoint: null };
  const done = (name, action) => async (...values) => { store.calls.push(name); return action(...values); };
  return Object.assign(store, {
    read: done('read', () => store.state), readFile: done('readFile', path => store.files.get(path) ?? null),
    replace: done('replace', (previous, state) => { store.previous = previous; store.state = state; return true; }),
    writeFile: done('writeFile', (path, bytes) => { store.files.set(path, bytes); return true; }),
    publish: done('publish', (state, checkpoint) => { store.checkpoint = checkpoint; store.published = state; return true; }),
  });
};
const first = vector.cases.find(({ id }) => id === 'tlog-commit-first-entries');
const settings = { origin, publicKey, clock: () => vector.at, sign: async input => signer(input).signature };
const entries = () => callEntries(vector, first, 'a');

test('the published checkpoint is one that a monitor accepts', async () => {
  const store = memory(), result = await commitAppend(entries(), settings, store);
  assert.equal(result.checkpoint, store.checkpoint);
  assert.deepEqual(store.published, { size: 3n, root: result.root, timestamp: BigInt(vector.at) });
  assert.deepEqual(store.state, { size: 3n, root: result.root, files: [] });
  const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\nquorum none\n`));
  const compared = await compareCheckpoints(result.checkpoint, result.checkpoint, policy, { at: vector.at, readTile: () => assert.fail('tile') });
  assert.equal(compared.result, 'SAME');
});

test('later changes to the entries and by the store have no effect', async () => {
  const store = memory(), { replace, writeFile, publish } = store, given = entries(), expected = (await commitAppend(entries(), settings, memory())).root;
  store.read = async () => { given[0].fill(0); given.length = 1; return store.state; };
  store.replace = async (previous, state) => {
    const result = await replace(previous, { ...state, files: state.files.map(({ path, bytes }) => ({ path, bytes: Buffer.from(bytes) })) });
    state.root.fill(0);
    for (const { bytes } of state.files) bytes.fill(0);
    store.state = { ...store.state, root: Buffer.from(expected) };
    return result;
  };
  store.writeFile = async (path, bytes) => { const result = await writeFile(path, Buffer.from(bytes)); bytes.fill(0); return result; };
  store.publish = async (state, checkpoint) => { state.root.fill(0); return publish(state, checkpoint); };
  const { size, root } = await commitAppend(given, settings, store);
  assert.deepEqual([size, root], [3n, expected]);
  assert.deepEqual(readTree({ size, root }, store.files), entries().map(String));
});

test('wrong settings, stores and entries reach no store', async () => {
  const store = memory(), refused = (list, options, target, code, extra = {}) =>
    assert.rejects(commitAppend(list, options, target), { code, entries: 'NOT_COMMITTED', ...extra });
  for (const attempts of [0, -1, 1.5, '4', null, maxAppendAttempts + 1]) await refused(entries(), { ...settings, attempts }, store, 'TLOG_COMMIT_SETTINGS');
  for (const key of ['origin', 'publicKey', 'clock', 'sign']) await refused(entries(), { ...settings, [key]: undefined }, store, 'TLOG_COMMIT_SETTINGS');
  await refused(entries(), { ...settings, origin: 'a name' }, store, 'TLOG_COMMIT_SETTINGS');
  await refused(entries(), undefined, store, 'TLOG_COMMIT_SETTINGS');
  for (const target of [undefined, null, {}, ...['read', 'readFile', 'replace', 'writeFile', 'publish'].map(name => ({ ...store, [name]: undefined }))]) await refused(entries(), settings, target, 'TLOG_COMMIT_SETTINGS');
  for (const list of [undefined, null, 'abc', new Proxy([], {}), new Set()]) await refused(list, settings, store, 'TLOG_TILES_INPUT');
  // The index of a bad entry is its place in the call.
  for (const entry of [Buffer.alloc(65536), 'text', undefined]) await refused([...entries(), entry], settings, store, 'TLOG_TILES_ENTRIES', { index: 3n });
  assert.deepEqual(store.calls, []);
});
