import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { publicKeyOf } from './tlog-commit-fixtures.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { maxPublishAttempts, publishCheckpoint } from './tlog-publish.mjs';
import { expectedOf, namesOf, noteOf, policyOf, runCase } from './tlog-publish-fixtures.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-publish.json', import.meta.url)));
const find = id => vector.cases.find(item => item.id === 'tlog-publish-' + id);
const satisfied = (note, policy, at) => {
  try { verifyCheckpointPolicy(note, policy, { at, maxFutureSkew: vector.maxFutureSkew }); return true; } catch { return false; }
};
const lastTime = item => item.steps.filter(step => step.startsWith('time ')).map(step => Number(step.slice(5))).filter(time => time > 0).at(-1) ?? item.at ?? vector.at;

assert.equal(vector.cases.length, 72);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, stored, policy } = await runCase(vector, item);
  assert.deepEqual(outcome, { answers: item.answers, writes: item.writes, final: item.final });
  assert.equal(expectedOf(outcome), item.expected);
  await checkCountingDefault(item.id, outcome, async () => (await runCase(vector, item)).outcome);
  // The rule of the function, for the note at the start and the one at the end.
  const before = noteOf(vector, item.stored), at = lastTime(item);
  if (outcome.writes.length === 0) assert.equal(stored, before);
  else if (before !== null) {
    const [old, last] = [before, stored].map(parseCheckpointEnvelope);
    assert.ok(last.size >= old.size);
    if (satisfied(before, policy, at)) assert.ok(satisfied(stored, policy, at));
  }
});

const both = find('first-with-quorum').policy, policy = policyOf(vector, both);
const note = (checkpoint, ...lines) => noteOf(vector, { checkpoint, lines });
const memory = stored => {
  const store = { stored, calls: [] };
  return Object.assign(store, {
    async read() { store.calls.push('read'); return store.stored; },
    async replace(previous, next) { store.calls.push('replace'); if (store.stored !== previous) return false; store.stored = next; return true; },
  });
};

// Draft section 9 recommends a call without entries after a failed append. Its checkpoint
// has a new log line and no witness line.
test('an append without entries keeps the witness lines that clients read', async () => {
  const published = memory(null), files = new Map(), log = publicKeyOf(vector.keys.log);
  let time = vector.at, state = null;
  const signatures = new Map(Object.values(vector.lines).filter(({ key, damaged }) => key === 'log' && !damaged).map(({ checkpoint, timestamp, text }) => {
    const { origin, size, rootHex } = vector.checkpoints[checkpoint];
    return [subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }).toString('hex'),
      Buffer.from(text.trimEnd().split(' ')[2], 'base64').subarray(12)];
  }));
  const clock = () => time;
  const store = {
    read: async () => state, readFile: async path => files.get(path) ?? null,
    replace: async (previous, next) => { state = next; return true; },
    writeFile: async (path, bytes) => { files.set(path, bytes); return true; },
    publish: async (_, checkpoint) => (await publishCheckpoint(checkpoint, policy, { clock, largerTreeNotCompared: true }, published)).published,
  };
  const { origin } = vector.checkpoints.three;
  const settings = { origin, publicKey: log, clock, sign: input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input') };
  const entries = (from, to) => Array.from({ length: to - from }, (_, i) => Buffer.from(`${vector.recordPrefixAscii}a-${from + i}`));
  const names = () => namesOf(vector, published.stored);

  assert.equal((await commitAppend(entries(0, 3), settings, store)).published, true);
  assert.deepEqual(names(), ['log-three']);
  await publishCheckpoint(note('three', 'log-three', 'w1-three', 'w2-three'), policy, { clock, largerTreeNotCompared: true }, published);
  assert.ok(satisfied(published.stored, policy, time));
  time = vector.at + 60;
  assert.equal((await commitAppend([], settings, store)).published, true);
  assert.deepEqual(names(), ['log-three-later', 'w1-three', 'w2-three']);
  assert.ok(satisfied(published.stored, policy, time));
  // A larger checkpoint waits for its witness lines.
  const larger = await commitAppend(entries(3, 4), settings, store);
  assert.deepEqual([larger.size, larger.published], [4n, false]);
  assert.deepEqual(names(), ['log-three-later', 'w1-three', 'w2-three']);
  const cosigned = larger.checkpoint + ['w1-four', 'w2-four'].map(id => vector.lines[id].text).join('');
  assert.deepEqual(await publishCheckpoint(cosigned, policy, { clock, largerTreeNotCompared: true }, published),
    { checkpoint: cosigned, published: true, quorumMet: true, comparedWithStored: false });
});

test('a larger checkpoint of another tree is published, and compareCheckpoints finds the fork', async () => {
  const item = find('larger-checkpoint-of-another-tree'), { stored } = await runCase(vector, item);
  assert.deepEqual(namesOf(vector, stored), ['log-other-four', 'w1-other-four', 'w2-other-four']);
  const { leafHash } = await import('../tools/merkle-consistency-tree.mjs');
  const tile = Buffer.concat([0, 1, 2, 3].map(i => leafHash(Buffer.from(`${vector.recordPrefixAscii}x-${i}`))));
  const { result } = await compareCheckpoints(noteOf(vector, item.stored), stored, policy, { at: vector.at, readTile: () => tile });
  assert.equal(result, 'INCONSISTENT');
});

test('wrong settings, stores and policies reach no store', async () => {
  const store = memory(null), clock = () => vector.at, next = note('three', 'log-three');
  const refused = (code, given, settings, target) => assert.rejects(publishCheckpoint(next, given, settings, target), { code });
  const settings = { clock, largerTreeNotCompared: true };
  for (const attempts of [0, -1, 1.5, '4', null, maxPublishAttempts + 1]) await refused('TLOG_PUBLISH_SETTINGS', policy, { ...settings, attempts }, store);
  for (const maxFutureSkew of [-1, 1.5, '30', null]) await refused('TLOG_PUBLISH_SETTINGS', policy, { ...settings, maxFutureSkew }, store);
  for (const invalid of [undefined, null, { ...settings, clock: undefined }, { ...settings, clock: vector.at }]) await refused('TLOG_PUBLISH_SETTINGS', policy, invalid, store);
  for (const target of [undefined, null, {}, { ...store, read: undefined }, { ...store, replace: undefined }]) await refused('TLOG_PUBLISH_SETTINGS', policy, settings, target);
  for (const time of [-1, 1.5, '1', undefined]) await refused('TLOG_PUBLISH_CLOCK', policy, { ...settings, clock: () => time }, store);
  // What the clock throws is not given to the caller, so it cannot look like a fork.
  for (const value of [Object.assign(new Error('clock'), { code: 'TLOG_PUBLISH_ROOT' }), Object.freeze(new Error('clock')), 'text', null, undefined])
    await assert.rejects(publishCheckpoint(next, policy, { ...settings, clock: () => { throw value; } }, store),
      error => error.code === 'TLOG_PUBLISH_CLOCK' && error !== value && !('cause' in error));
  for (const given of [undefined, null, {}, { ...policy }]) await refused('TLOG_POLICY', given, settings, store);
  for (const value of [undefined, null, Buffer.from(next), 3]) await assert.rejects(publishCheckpoint(value, policy, settings, store), { code: 'CHECKPOINT_ENCODING' });
  assert.deepEqual(store.calls, []);
});

test('the methods are called on the store, once for a first note', async () => {
  class Store { note = null; calls = []; async read() { this.calls.push(['read']); return this.note; }
    async replace(...values) { this.calls.push(['replace', ...values]); this.note = values[1]; return true; } }
  const store = new Store(), next = note('three', 'log-three');
  assert.deepEqual(await publishCheckpoint(next, policy, { clock: () => vector.at, largerTreeNotCompared: true }, store),
    { checkpoint: next, published: true, quorumMet: false, comparedWithStored: false });
  assert.deepEqual(store.calls, [['read'], ['replace', null, next]]);
});
