import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { noteOf, policyOf, treeOf } from './checkpoint-follow-fixtures.mjs';
import { policyOf as quorumPolicyOf } from './quorum-intersection-fixtures.mjs';
import { quorumIntersection } from './quorum-intersection.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { evidenceOf, runCase } from './witness-faults-fixtures.mjs';
import { witnessFaults } from './witness-faults.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('witness-faults'), quorums = read('quorum-intersection');
const byID = id => vector.cases.find(item => item.id === `witness-faults-${id}`);
const input = id => evidenceOf(vector, byID(id)), policy = policyOf(vector, byID('both-faults').policy);

assert.equal(vector.cases.length, 56);
for (const item of vector.cases) test(item.id, () => {
  const { id, stored, received, policy: lines, evidence, ...outcome } = item;
  assert.deepEqual(runCase(vector, item), outcome);
});

test('the evidence of compareCheckpoints is accepted as it is', async () => {
  const { storedNote, receivedNote } = input('fork-with-one-common-key');
  const { evidence } = await compareCheckpoints(storedNote, receivedNote, policy, { at: vector.at, readTile: path => treeOf(vector, 'f13').read(path) });
  assert.deepEqual(witnessFaults(evidence, policy).witnesses.map(({ keyName, faults }) => [keyName, faults]), [['witness.example/w1', ['INCONSISTENT_TREES']]]);
});

test('a smaller size at a later time passes the policy and compares as OLDER', async () => {
  const { storedNote, receivedNote } = input('quorum-none'), rules = policyOf(vector, byID('quorum-none').policy);
  const { result, stored, received } = await compareCheckpoints(storedNote, receivedNote, rules, { at: vector.at, readTile: path => treeOf(vector, 'n13').read(path) });
  assert.deepEqual([result, stored.policy, received.policy], ['OLDER', 'MET', 'MET']);
});

test('a fork that passes the policy twice names at least minKeys keys', async () => {
  const pairs = quorums.forks.map(item => [item.notes.map(side => noteOf(quorums, side)), quorumPolicyOf(quorums, item.policy), quorums.at, path => treeOf(quorums, item.notes[1].checkpoint).read(path)]);
  const own = byID('fork-with-one-common-key');
  pairs.push([[own.stored, own.received].map(side => noteOf(vector, side)), policy, vector.at, path => treeOf(vector, 'f13').read(path)]);
  const counts = [];
  for (const [notes, rules, at, readTile] of pairs) {
    try { for (const note of notes) verifyCheckpointPolicy(note, rules, { at }); } catch { continue; }
    const { evidence } = await compareCheckpoints(...notes, rules, { at, readTile });
    const named = witnessFaults(evidence, rules).witnesses.filter(({ faults }) => faults.includes('INCONSISTENT_TREES')).length, { minKeys } = quorumIntersection(rules);
    assert.ok(named >= minKeys);
    counts.push([minKeys, named]);
  }
  assert.deepEqual(counts, [[0, 0], [0, 0], [1, 1], [1, 1]]);
});

test('notes can have 65 signature lines', () => {
  const filler = count => Array.from({ length: count }, (_, i) => `\u2014 filler.example/${i} ${Buffer.alloc(5, i + 1).toString('base64')}\n`).join('');
  const { storedNote, ...rest } = input('smaller-size-later'), lines = storedNote.split('\n\n')[1].trimEnd().split('\n').length;
  const run = count => witnessFaults({ storedNote: storedNote + filler(count - lines), ...rest }, policy);
  assert.deepEqual(run(65).witnesses[0].faults, ['SMALLER_LATER']);
  assert.throws(() => run(66), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
});

test('wrong arguments fail the call', () => {
  const good = input('fork-with-one-common-key'), refused = (evidence, code) => assert.throws(() => witnessFaults(evidence, policy), { code });
  for (const value of [undefined, null, 'evidence', new Proxy(good, {}), { ...good, proof: undefined }, { ...good, proof: new Proxy([], {}) }, { ...good, proof: Array(65).fill(Buffer.alloc(32)) },
    { ...good, proof: ['x'] }, { ...good, computedRoot: undefined }, { ...good, computedRoot: Buffer.alloc(31) }]) refused(value, 'CHECKPOINT_FOLLOW_EVIDENCE');
  refused({ ...good, receivedNote: 'note' }, 'CHECKPOINT_ENCODING');
  for (const value of [undefined, { ...policy }]) assert.throws(() => witnessFaults(good, value), { code: 'TLOG_POLICY' });
});

test('a caller that changes a result does not change its evidence', () => {
  const evidence = input('both-faults'), [{ stored, name }] = witnessFaults(evidence, policy).witnesses;
  stored.root.fill(0);
  name.fill(0);
  const [again] = witnessFaults(evidence, policy).witnesses;
  assert.deepEqual([again.stored.root.toString('hex'), again.name.toString()], [vector.checkpoints.f13.rootHex, 'w1']);
});
