import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { consistencyProofFromTiles, requiredTiles } from './tlog-tiles.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';
import { witnessFaults } from './witness-faults.mjs';
import { checkWitnessState, maxWitnessRestoreNotes } from './witness-restore.mjs';
import { checkpointOf, expectedOf, keyOf, noteOf, recordOf, runCase, settingsOf, sourceVectors, tilesOf, treeOf } from './witness-restore-fixtures.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('witness-restore'), logKey = read('tlog-restore').keys.log, at = 1700000100;
assert.equal(vector.cases.length, 80);
assert.deepEqual(vector.sourceVectors, sourceVectors);
const faultsOf = (evidence, policy) => witnessFaults(evidence, policy).witnesses.flatMap(({ faults }) => faults);

// Reads a monitor checkpoint as a client does.
async function monitor(note, witness, logs) {
  const server = createServer((request, response) => { request.resume(); request.on('end', () => response.end(note)); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    return await getMonitorCheckpoint(`http://127.0.0.1:${server.address().port}/`, note.slice(0, note.indexOf('\n')), witness, logs);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

for (const item of vector.cases) test(item.id, async () => {
  const { answer, notes, outcome } = await runCase(vector, item);
  const { id, witness, logs, record, notes: _, written, changes, expected, ...frozen } = item;
  assert.deepEqual(outcome, frozen);
  assert.equal(expectedOf(outcome), expected);
  if (!answer) return;
  assert.equal(answer.next !== null, answer.result === 'BEHIND');
  assert.equal(answer.conflicts.length > 0, answer.result === 'INCONSISTENT');
  // Anyone can check the evidence without tiles. One of the two keys signed each tree.
  const policy = parseTlogPolicy(Buffer.from([`log ${verifierKey(logKey)}`, `witness a ${verifierKey(vector.keys.w)}`, `witness b ${verifierKey(vector.keys['w-old'])}`, 'quorum none\n'].join('\n')));
  for (const { evidence } of answer.conflicts) if (evidence) {
    const faults = faultsOf(evidence, policy);
    assert.deepEqual([...new Set(faults)], id.endsWith('old-key-signed-another-tree') ? [] : ['INCONSISTENT_TREES']);
  }
  if (!answer.next) return;
  // The next record has the form that the witness functions read, and it is current.
  const settings = settingsOf(vector, item), tiles = tilesOf(written);
  assert.equal((await checkWitnessState(answer.next, notes, settings, { readTile: async path => tiles.get(path) ?? null })).result, 'CURRENT');
  if (!answer.next.monitorNote || id.endsWith('far-future')) return;
  // A monitor accepts the note under each witness key whose line was kept.
  const own = parseMonitorCheckpointEnvelope(answer.next.monitorNote).signatures.filter(({ name }) => name === settings.name).length;
  const read = await Promise.all([settings.publicKey, settings.previousKey?.publicKey].filter(Boolean).map(publicKey =>
    monitor(answer.next.monitorNote, { name: settings.name, publicKey, at: at + 100 }, settings.logKeys()).then(() => 1, error => { assert.equal(error.code, 'MONITOR_WITNESS_SIGNATURE'); return 0; })));
  assert.ok(own > 0);
  assert.equal(read.reduce((a, b) => a + b), own);
});

const find = id => vector.cases.find(item => item.id === 'witness-restore-' + id);
test('a call without the record gives the evidence that a conflict of the record leaves out', async () => {
  const item = vector.cases.find(({ id }) => id === 'witness-restore-record-and-checkpoint-of-another-tree');
  const conflicts = async record => (await runCase(vector, { ...item, record })).outcome.conflicts.map(({ note, evidence }) => [note, evidence && evidence.notes]);
  assert.deepEqual(await conflicts(item.record), [[null, null]]);
  assert.deepEqual(await conflicts(null), [[0, [0, 1]]]);
});

test('wrong settings and notes read no tile', async () => {
  const item = find('record-is-behind'), record = recordOf(vector, item.record), settings = settingsOf(vector, item), note = noteOf(vector, item.notes[0]);
  const store = { readTile: () => assert.fail('a tile was read') };
  const refuses = (...args) => assert.rejects(checkWitnessState(...args), { code: 'WITNESS_RESTORE_SETTINGS' });
  for (const notes of [undefined, null, note, [], new Set([note]), new Proxy([note], {}), Array(maxWitnessRestoreNotes + 1).fill(note)]) await refuses(record, notes, settings, store);
  for (const wrong of [undefined, null, {}, { readTile: 'x' }]) await refuses(record, [note], settings, wrong);
  const ed25519 = keyOf(vector, 'log-ed').publicKey;
  for (const wrong of [undefined, null, {}, { ...settings, publicKey: ed25519 }, { ...settings, logKeys: [] }, { ...settings, logKeys: () => [] }, { ...settings, logKeys: () => undefined },
    { ...settings, previousKey: null }, { ...settings, previousKey: {} }, { ...settings, previousKey: { publicKey: settings.publicKey } }, { ...settings, previousKey: { publicKey: ed25519 } }])
    await refuses(record, [note], wrong, store);
  for (const wrong of [undefined, 5, Buffer.from(note)]) await assert.rejects(checkWitnessState(record, [note, wrong], settings, store), { code: 'WITNESS_RESTORE_NOTE', note: 1 });
  const tiles = tilesOf(item.written);
  assert.equal((await checkWitnessState(record, Array(maxWitnessRestoreNotes).fill(note), settings, { readTile: async path => tiles.get(path) ?? null })).result, 'BEHIND');
});

test('the result does not share memory with the record', async () => {
  const item = find('time-of-a-larger-record-is-behind'), record = recordOf(vector, item.record), before = Buffer.from(record.root), tiles = tilesOf(item.written);
  const { largest, next } = await checkWitnessState(record, item.notes.map(note => noteOf(vector, note)), settingsOf(vector, item), { readTile: async path => tiles.get(path) ?? null });
  largest.root.fill(0);
  assert.deepEqual(next.root, before);
  next.root.fill(0);
  assert.deepEqual(record.root, before);
});

// A witness with a memory store. The key exists only in this test.
const name = 'witness.example/live', { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), { origin } = checkpointOf(vector, 'a303');
const logKeys = () => [keyOf(vector, 'log')];
const policy = parseTlogPolicy(Buffer.from(`log ${verifierKey(logKey)}\nwitness w ${mlDsa87WitnessVerifierKey(name, publicKey)}\nquorum none\n`));
const same = (a, b) => a === null || b === null ? a === b : a.size === b.size && a.root.equals(b.root) && a.timestamp === b.timestamp;
const signedBy = tree => noteOf(vector, { checkpoint: tree, lines: [`log-${tree}`] });
const proofOf = (tree, size) => consistencyProofFromTiles(treeOf(tree), BigInt(size),
  new Map(requiredTiles(treeOf(tree).size, 0n, BigInt(size)).map(({ path }) => [path, tilesOf([tree]).get(path)])));
function openWitness(commit) {
  const witness = { record: null, note: null, time: at, signed: [] };
  const store = {
    read: async () => witness.record,
    replace: async (_, previous, next) => { if (!same(previous, witness.record)) return false; witness.record = next; if (next.monitorNote) witness.note = next.monitorNote; return true; },
    publish: async (_, __, note) => { witness.note = note; return true; },
  };
  return Object.assign(witness, { store,
    async ask(tree, oldSize) {
      witness.time += 10;
      const proof = oldSize === 0 || BigInt(oldSize) === treeOf(tree).size ? [] : proofOf(tree, oldSize).proof;
      const { status, body } = await commit(Buffer.from(`old ${oldSize}\n${proof.map(hash => hash.toString('base64') + '\n').join('')}\n${signedBy(tree)}`),
        { name, publicKey, logKeys, clock: () => witness.time, sign: input => signRaw(null, input, privateKey) }, store);
      if (status === 200) witness.signed.push({ tree, note: signedBy(tree) + body });
      return status === 409 ? `409 ${body.trim()}` : status;
    },
    check: (tree, notes = witness.signed.map(({ note }) => note)) => checkWitnessState(witness.record, notes, { name, publicKey, logKeys }, { readTile: async path => tilesOf([tree]).get(path) ?? null }),
    load: next => store.replace(origin, witness.record, next),
    // The faults of this witness in two of its cosignatures.
    faults(first, second) {
      const [a, b] = [first, second].map(({ tree }) => treeOf(tree)), small = a.size < b.size ? a : b, large = small === a ? second.tree : first.tree;
      let given = { computedRoot: null, proof: [] };
      if (a.size !== b.size) {
        const { oldRoot, proof } = proofOf(large, small.size);
        if (!oldRoot.equals(small.root)) given = { computedRoot: oldRoot, proof };
      }
      return faultsOf({ storedNote: first.note, receivedNote: second.note, ...given }, policy);
    },
  });
}
// The witness cosigned a300 and a303, and its record is that of a300 again, or gone.
async function restored(commit, gone) {
  const witness = openWitness(commit);
  assert.equal(await witness.ask('a300', 0), 200);
  const backup = witness.record;
  assert.equal(await witness.ask('a303', 300), 200);
  witness.record = gone ? null : backup;
  return witness;
}
// A request for another tree of a larger or the same size, and for another tree without a
// record. The status after the check is that of a witness that lost nothing.
const requests = [['x305', 300, false], ['x303', 300, false], ['x305', 0, true]];
for (const [label, commit] of [['commitAddCheckpoint', commitAddCheckpoint], ['commitThenSign', commitThenSign]]) for (const [tree, oldSize, gone] of requests) {
  const title = `${label}, ${tree} ${gone ? 'without a record' : 'from the old record'}`;
  test(`without the check the witness signs two trees: ${title}`, async () => {
    const witness = await restored(commit, gone);
    assert.equal(await witness.ask(tree, oldSize), 200);
    assert.deepEqual(witness.faults(witness.signed[1], witness.signed[2]), ['INCONSISTENT_TREES']);
    const { result, next } = await witness.check(tree);
    assert.deepEqual([result, next], ['INCONSISTENT', null]);
  });
  test(`with the check the witness refuses the other tree: ${title}`, async () => {
    const witness = await restored(commit, gone), { result, next } = await witness.check('a303');
    assert.equal(result, 'BEHIND');
    assert.equal(await witness.load(next), true);
    assert.equal((await witness.check('a303')).result, 'CURRENT');
    assert.equal(await witness.ask(tree, oldSize), '409 303');
    // Its client continues from the size in the answer. The proof cannot hold.
    assert.equal(await witness.ask(tree, 303), 422);
    assert.equal(await witness.ask('a305', 303), 200);
    assert.deepEqual(witness.faults(witness.signed[1], witness.signed[2]), []);
  });
}

// The log is honest here. Only the witness is at fault.
for (const checked of [false, true]) test(`a late request for a smaller size of the same tree ${checked ? 'is refused with the check' : 'gives a smaller later cosignature without the check'}`, async () => {
  const witness = openWitness(commitAddCheckpoint);
  assert.equal(await witness.ask('a300', 0), 200);
  const backup = witness.record;
  assert.equal(await witness.ask('a305', 300), 200);
  witness.record = backup;
  if (checked) assert.equal(await witness.load((await witness.check('a305')).next), true);
  assert.equal(await witness.ask('a303', 300), checked ? '409 305' : 200);
  if (!checked) assert.deepEqual(witness.faults(witness.signed[1], witness.signed[2]), ['SMALLER_LATER']);
});

test('the time of the witness does not go back after the check', async () => {
  const witness = await restored(commitAddCheckpoint, false), { next } = await witness.check('a303');
  await witness.load(next);
  // The clock is behind the last cosignature.
  witness.time -= 15;
  await assert.rejects(witness.ask('a305', 303), { code: 'ADD_CHECKPOINT_CLOCK' });
  assert.equal(witness.signed.length, 2);
});

test('a record that another request changed is not replaced', async () => {
  const witness = await restored(commitAddCheckpoint, false), previous = witness.record, { next } = await witness.check('a303');
  await witness.load(next);
  assert.equal(await witness.ask('a305', 303), 200);
  assert.equal(await witness.store.replace(origin, previous, next), false);
  assert.equal(witness.record.size, 305n);
  assert.equal((await witness.check('a305')).result, 'CURRENT');
});

// The premise: the function knows only the checkpoints that it gets.
test('a larger cosigned checkpoint that is not given is not found', async () => {
  const witness = await restored(commitAddCheckpoint, false);
  assert.equal((await witness.check('a300', [witness.signed[0].note])).result, 'CURRENT');
  assert.equal(await witness.ask('x305', 300), 200);
  assert.deepEqual(witness.faults(witness.signed[1], witness.signed[2]), ['INCONSISTENT_TREES']);
});
