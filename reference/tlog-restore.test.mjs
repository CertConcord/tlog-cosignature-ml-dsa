import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mlDsa87C2spVerifierKey } from './c2sp-key-id.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { checkLogState, maxRestoreNotes } from './tlog-restore.mjs';
import { entriesOf, expectedOf, filesOf, noteOf, policyOf, runCase, stateOf } from './tlog-restore-fixtures.mjs';
import { entriesFromTiles, requiredEntryFiles } from './tlog-tiles.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-restore.json', import.meta.url)));
assert.equal(vector.cases.length, 68);
// Cases with two roots of one smaller size. They use the trees and lines of the first file.
const sameSize = JSON.parse(readFileSync(new URL('../vectors/tlog-restore-same-size.json', import.meta.url)));
assert.equal(sameSize.cases.length, 5);
// A call with a state and the same call without it.
const nullState = JSON.parse(readFileSync(new URL('../vectors/tlog-restore-null-state.json', import.meta.url)));
assert.equal(nullState.cases.length, 2);
// Partial files were removed before the restore.
const removedFiles = JSON.parse(readFileSync(new URL('../vectors/tlog-restore-removed-files.json', import.meta.url)));
assert.equal(removedFiles.cases.length, 8);
for (const item of [...vector.cases, ...sameSize.cases, ...nullState.cases, ...removedFiles.cases]) test(item.id, async () => {
  const { answer, notes, outcome } = await runCase(vector, item);
  const { id, policy, state, notes: _, written, changes, removedBySize, expected, ...frozen } = item;
  assert.deepEqual(outcome, frozen);
  assert.equal(expectedOf(outcome), expected);
  if (!answer) return;
  assert.equal(answer.next !== null, answer.result === 'BEHIND');
  assert.equal(answer.conflicts.length > 0, answer.result === 'INCONSISTENT');
  // Anyone can check the evidence without files.
  for (const [i, { note, evidence }] of answer.conflicts.entries()) if (evidence) {
    const { stored, received } = verifyInconsistency(evidence, policyOf(vector, policy));
    assert.equal(stored.size, parseCheckpointEnvelope(notes[note]).size);
    const other = parseCheckpointEnvelope(notes[item.conflicts[i].evidence.notes[1]]);
    assert.deepEqual([received.size, received.root], [other.size, other.root]);
  }
});

const find = id => vector.cases.find(item => item.id === 'tlog-restore-' + id);
test('wrong settings and notes read no file', async () => {
  const item = find('state-is-behind'), policy = policyOf(vector, item.policy), state = stateOf(vector, item.state);
  const note = noteOf(vector, item.notes[0]), store = { readFile: () => assert.fail('a file was read') };
  const refuses = (code, ...args) => assert.rejects(checkLogState(...args), { code });
  for (const notes of [undefined, null, note, [], new Set([note]), new Proxy([note], {}), Array(maxRestoreNotes + 1).fill(note)])
    await refuses('TLOG_RESTORE_SETTINGS', state, notes, policy, store);
  for (const wrong of [undefined, null, {}, { readFile: 'x' }]) await refuses('TLOG_RESTORE_SETTINGS', state, [note], policy, wrong);
  for (const wrong of [undefined, 5, Buffer.from(note)]) await assert.rejects(checkLogState(state, [note, wrong], policy, store), { code: 'TLOG_RESTORE_NOTE', note: 1 });
  await assert.rejects(checkLogState(state, [note], {}, store));
  const files = filesOf(vector, item);
  const { result } = await checkLogState(state, Array(maxRestoreNotes).fill(note), policy, { readFile: async path => files.get(path) ?? null });
  assert.equal(result, 'BEHIND');
});

test('the result does not share memory with the state', async () => {
  const item = find('same-tree'), state = stateOf(vector, item.state), before = Buffer.from(state.root);
  const { largest } = await checkLogState(state, item.notes.map(note => noteOf(vector, note)), policyOf(vector, item.policy), { readFile: async () => null });
  largest.root.fill(0);
  assert.deepEqual(state.root, before);
});

// A log with a memory store. The key exists only in this test.
const origin = 'log.example/restore', at = 1700000100, { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, publicKey)}\nquorum none\n`));
const same = (a, b) => a === null || b === null ? a === b : a.size === b.size && a.root.equals(b.root);
function openLog() {
  const log = { state: null, files: new Map(), changed: [], signed: [] };
  const store = {
    read: async () => log.state,
    readFile: async path => log.files.get(path) ?? null,
    replace: async (previous, next) => { if (!same(previous, log.state)) return false; log.state = next; return true; },
    writeFile: async (path, bytes) => {
      if (log.files.has(path) && !log.files.get(path).equals(bytes)) log.changed.push(path);
      log.files.set(path, bytes);
      return true;
    },
    publish: async (_, checkpoint) => { log.signed.push(checkpoint); return true; },
  };
  const settings = { origin, publicKey, sign: input => signRaw(null, input, privateKey), clock: () => at };
  return Object.assign(log, { store,
    append: (who, count) => commitAppend(entriesOf(vector, who, count), settings, store),
    check: (notes = log.signed) => checkLogState(log.state, notes, policy, store),
    // Loads `next` as the draft says.
    load: next => store.replace(log.state && { size: log.state.size, root: log.state.root }, next),
    compare: (a, b) => compareCheckpoints(a, b, policy, { at, readTile: async path => log.files.get(path) }).then(({ result }) => result),
    entries: (note, start) => {
      const tree = parseCheckpointEnvelope(note), { tiles, bundles } = requiredEntryFiles(tree.size, start, tree.size);
      return entriesFromTiles(tree, start, tree.size, new Map([...tiles, ...bundles].map(({ path }) => [path, log.files.get(path)]))).map(({ entry }) => entry);
    },
  });
}
const restored = async () => {
  const log = openLog();
  await log.append('a', 300);
  const backup = log.state;
  await log.append('b', 3);
  log.state = backup;
  return log;
};

// Without the check the log key signs a second tree. Three entries give the size of the
// published checkpoint again and change its files.
for (const count of [3, 5]) {
  test(`without the check ${count} entries after a restore fork the log`, async () => {
    const log = await restored(), { checkpoint } = await log.append('x', count);
    assert.equal(await log.compare(log.signed[1], checkpoint), 'INCONSISTENT');
    assert.equal(log.changed.length, count === 3 ? 2 : 0);
    if (count === 3) assert.throws(() => log.entries(log.signed[1], 300n), { code: 'TLOG_TILES_ROOT' });
    // Both checkpoints are signed now, so no state can continue.
    assert.equal((await log.check()).result, 'INCONSISTENT');
  });
  for (const quorum of [false, true]) test(`with the check ${count} entries after a restore continue the log${quorum ? ', and only a witness has the last checkpoint' : ''}`, async () => {
    const log = await restored(), published = log.signed[1];
    // A larger checkpoint can be known to a witness before it is published.
    const notes = quorum ? [log.signed[0], published] : [published];
    const { result, next } = await log.check(notes);
    assert.equal(result, 'BEHIND');
    assert.equal(await log.load(next), true);
    assert.equal((await log.check()).result, 'CURRENT');
    const { size, checkpoint } = await log.append('x', count);
    assert.equal(size, 303n + BigInt(count));
    assert.equal(await log.compare(published, checkpoint), 'NEWER');
    assert.deepEqual(log.changed, []);
    assert.deepEqual(log.entries(published, 300n), entriesOf(vector, 'b', 3));
    assert.deepEqual(log.entries(checkpoint, 300n), [...entriesOf(vector, 'b', 3), ...entriesOf(vector, 'x', count)]);
  });
}

test('a state that another call changed is not replaced', async () => {
  const log = await restored(), previous = log.state, { next } = await log.check();
  // Another process has loaded the state and has appended.
  assert.equal(await log.load(next), true);
  const { checkpoint } = await log.append('c', 2);
  assert.equal(await log.store.replace({ size: previous.size, root: previous.root }, next), false);
  assert.equal(log.state.size, 305n);
  assert.equal((await log.check()).result, 'CURRENT');
  assert.equal(await log.compare(log.signed[1], checkpoint), 'NEWER');
});

// The entries of a state that was stored and not signed are lost with it. Their files can
// already be public, and a later append of the same size gives their paths other bytes.
test('files of entries that were not signed get other bytes after a restore', async () => {
  const log = openLog();
  await log.append('a', 303);
  const backup = log.state, published = log.signed[0];
  // The process stops after all files and before the signature.
  const lost = commitAppend(entriesOf(vector, 'lost', 2), { origin, publicKey, sign: () => { throw new Error('stopped'); }, clock: () => at }, log.store);
  await assert.rejects(lost, { code: 'TLOG_COMMIT_SIGNER', entries: 'COMMITTED' });
  assert.equal(log.state.size, 305n);
  log.state = backup;
  assert.equal((await log.check()).result, 'CURRENT');
  const { checkpoint } = await log.append('x', 2);
  assert.deepEqual(log.changed, ['tile/entries/001.p/49', 'tile/0/001.p/49']);
  assert.equal(await log.compare(published, checkpoint), 'NEWER');
  assert.deepEqual(log.entries(checkpoint, 303n), entriesOf(vector, 'x', 2));
});

// The premise: the function knows only the checkpoints that it gets.
test('a larger signed checkpoint that is not given is not found', async () => {
  const log = await restored();
  const { result } = await log.check([log.signed[0]]);
  assert.equal(result, 'CURRENT');
  const { checkpoint } = await log.append('x', 5);
  assert.equal(await log.compare(log.signed[1], checkpoint), 'INCONSISTENT');
});
