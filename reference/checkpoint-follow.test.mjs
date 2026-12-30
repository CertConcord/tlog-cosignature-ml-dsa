import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkPresent, presentCase } from './superseded-fixtures.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { compareCase, evidenceCase, noteOf, outcomeFields, policyOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/checkpoint-follow.json'));
const byID = id => [...vector.cases, ...vector.evidenceCases].find(item => item.id === 'checkpoint-follow-' + id);
const recorded = (item, fields) => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.deepEqual([vector.cases.length, vector.evidenceCases.length], [49, 38]);
for (const item of vector.cases) test(item.id, async () => {
  const { value, outcome } = await compareCase(vector, item);
  const expected = recorded(presentCase(item), outcomeFields);
  checkPresent(item, outcome);
  assert.deepEqual(outcome, expected);
  // The evidence of a result passes the check that uses no tiles.
  if (value) verifyInconsistency(value, policyOf(vector, item.policy));
});
for (const item of vector.evidenceCases) test(item.id, () =>
  assert.deepEqual(evidenceCase(vector, item), recorded(item, ['expected', 'note', 'storedLogs', 'receivedLogs'])));

test('the source vectors of the checkpoint comparison are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest);
});

const inputs = id => { const item = byID(id); return [noteOf(vector, item.stored), noteOf(vector, item.received), policyOf(vector, item.policy)]; };
const { at } = vector;

test('changes that a caller makes during a tile read have no effect', async () => {
  const [stored, received, policy] = inputs('fork-with-old-witness-line'), honest = treeOf(vector, 'n5');
  const options = { at, maxAge: 3600, maxFutureSkew: 30 };
  options.readTile = async path => {
    Object.assign(options, { at: 0, maxAge: undefined, maxFutureSkew: 0, readTile: () => honest.read(path) });
    await new Promise(setImmediate);
    return treeOf(vector, 'f5').read(path);
  };
  const { result, received: { policy: outcome } } = await compareCheckpoints(stored, received, policy, options);
  assert.deepEqual([result, outcome], ['INCONSISTENT', 'TLOG_POLICY_QUORUM_NOT_MET']);
});

test('a comparison needs a policy with a log, valid times and a tile reader', async () => {
  const [stored, received, policy] = inputs('newer'), settings = { at, readTile: () => assert.fail('no tile is read') };
  const refused = (code, ...values) => assert.rejects(compareCheckpoints(...values), { code });
  for (const readTile of [undefined, null, {}]) await refused('CHECKPOINT_FOLLOW_SETTINGS', stored, received, policy, { ...settings, readTile });
  await refused('CHECKPOINT_FOLLOW_SETTINGS', stored, received, policy);
  for (const change of [{ at: undefined }, { at: -1 }, { maxFutureSkew: 1.5 }, { maxAge: -1 }]) await refused('TLOG_POLICY_TIME', stored, received, policy, { ...settings, ...change });
  await refused('TLOG_POLICY', stored, received, { ...policy }, settings);
  await refused('TLOG_POLICY_NO_LOG', stored, received, policyOf(vector, ['quorum none']), settings);
  for (const note of [undefined, Buffer.from(stored), stored.trimEnd()]) {
    await refused('CHECKPOINT_ENCODING', note, received, policy, settings);
    await refused('CHECKPOINT_ENCODING', stored, note, policy, settings);
  }
});

test('the error for a tile that cannot be read has the path and the cause', async () => {
  const cause = new Error('tile store');
  await assert.rejects(compareCheckpoints(...inputs('newer'), { at, readTile: () => { throw cause; } }), { code: 'CHECKPOINT_FOLLOW_TILE', path: 'tile/0/000.p/5', cause });
});

test('evidence of another form is refused', async () => {
  const [storedNote, receivedNote, policy] = inputs('fork-newer');
  const { evidence } = await compareCheckpoints(storedNote, receivedNote, policy, { at, readTile: path => treeOf(vector, 'f5').read(path) });
  verifyInconsistency(evidence, policy);
  const { proof, computedRoot } = evidence, wide = Buffer.concat([computedRoot, Buffer.alloc(1)]);
  const shadowed = Object.defineProperty(Buffer.from(wide), 'length', { value: 32 });
  for (const value of [null, undefined, 'evidence', new Proxy(evidence, {}), {}, { ...evidence, proof: null }, { ...evidence, proof: new Proxy(proof, {}) },
    { ...evidence, proof: { ...proof, length: proof.length } }, { ...evidence, proof: proof.map(hash => hash.toString('hex')) }, { ...evidence, proof: Object.assign([...proof], { 0: undefined }) },
    { ...evidence, computedRoot: computedRoot.toString('hex') }, { ...evidence, computedRoot: wide }, { ...evidence, computedRoot: shadowed }, { ...evidence, computedRoot: undefined }])
    assert.throws(() => verifyInconsistency(value, policy), { code: 'CHECKPOINT_FOLLOW_EVIDENCE' });
  assert.throws(() => verifyInconsistency(evidence, { ...policy }), { code: 'TLOG_POLICY' });
  assert.throws(() => verifyInconsistency({ ...evidence, storedNote: Buffer.from(storedNote) }, policy), { code: 'CHECKPOINT_ENCODING' });
});

test('the policy accepts each side of a fork when it is seen alone', () => {
  const [stored, received, policy] = inputs('fork-with-quorum');
  for (const note of [stored, received]) assert.equal(verifyCheckpointPolicy(note, policy, { at }).quorumNone, false);
});
