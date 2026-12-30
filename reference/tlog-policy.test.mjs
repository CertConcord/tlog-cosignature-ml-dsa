import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { describeResult, expandNote, expandPolicy } from './tlog-policy-fixtures.mjs';
import { parseTlogPolicy, parseVerifierKey, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-policy.json', import.meta.url)));
const sha = value => createHash('sha256').update(value).digest('hex');
const names = list => list.map(item => item.name.toString('latin1'));
const outcome = run => { try { return { code: 'VALID', value: run() }; } catch (error) { return { code: error.code, error }; } };

for (const item of vector.cases) test(item.id, async () => {
  if (item.kind === 'vkey') {
    assert.equal(outcome(() => parseVerifierKey(item.text, item.role)).code, item.expected);
    return;
  }
  const bytes = expandPolicy(vector.vkeys, item.policy);
  assert.equal(sha(bytes), item.policySha256);
  if (item.kind === 'policy') {
    assert.equal(outcome(() => parseTlogPolicy(bytes)).code, item.expected);
    return;
  }
  const note = expandNote(vector, item.note);
  assert.equal(sha(note), item.noteSha256);
  const replay = () => {
    const counting = countingForCase(item.id), policy = parseTlogPolicy(bytes, counting);
    const { code, value, error } = outcome(() => verifyCheckpointPolicy(note, policy, item.settings));
    const reported = value ?? error;
    if (value || code === 'TLOG_POLICY_QUORUM_NOT_MET') removeCountMarker(reported, counting);
    return { code, result: value && describeResult(value), counted: names(reported.witnesses ?? []),
      notCounted: (reported.notCounted ?? []).map(entry => [entry.name.toString('latin1'), entry.reason]) };
  };
  const expected = { code: item.expected, result: item.result, counted: item.counted, notCounted: item.notCounted };
  assert.deepEqual(replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

const byID = id => vector.cases.find(item => item.id === id);
const accepted = byID('tlog-policy-checkpoint-two-of-three-mixed');
const policyBytes = expandPolicy(vector.vkeys, accepted.policy);
const note = expandNote(vector, accepted.note);

test('verifier key producers give the form each role reads', () => {
  const key = parseVerifierKey(vector.vkeys.a87, 'witness');
  assert.equal(mlDsa87WitnessVerifierKey(key.name, key.publicKey), vector.vkeys.a87);
  assert.equal(mlDsa87C2spVerifierKey(key.name, key.publicKey), vector.vkeys['a87-log-form']);
  assert.equal(parseVerifierKey(vector.vkeys['a87-log-form'], 'log').algorithm, 'ml-dsa-87');
  assert.throws(() => parseVerifierKey(vector.vkeys.a87, 'mirror'), { code: 'VERIFIER_KEY_ROLE' });
  assert.throws(() => parseVerifierKey(Buffer.from(vector.vkeys.a87), 'witness'), { code: 'VERIFIER_KEY' });
  const ed25519 = createPublicKey({ key: Buffer.from(JSON.parse(readFileSync(new URL('../vectors/extension-log-line.json', import.meta.url))).keys.ed25519, 'hex'), format: 'der', type: 'spki' });
  assert.throws(() => mlDsa87WitnessVerifierKey(key.name, ed25519), { code: 'NOTE_KEY_SCHEME' });
});

test('policy input is bytes and is copied before parsing', () => {
  for (const value of [policyBytes.toString('latin1'), null, [...policyBytes.subarray(0, 4)], new Proxy(policyBytes, {}), new DataView(new ArrayBuffer(4))])
    assert.throws(() => parseTlogPolicy(value), { code: 'TLOG_POLICY_ENCODING' });
  const backing = new Uint8Array(policyBytes.length + 9).fill(0xff);
  backing.set(policyBytes, 5);
  const view = backing.subarray(5, 5 + policyBytes.length);
  Object.defineProperty(view, 'length', { value: 1 });
  const policy = parseTlogPolicy(view, { countMlDsa44: true });
  backing.fill(0);
  assert.equal(verifyCheckpointPolicy(note, policy, accepted.settings).witnesses.length, 2);
});

test('the summary shows the policy and cannot change it', () => {
  const policy = parseTlogPolicy(expandPolicy(vector.vkeys, byID('tlog-policy-urls-kept-as-text').policy));
  assert.equal(policy.logs[0].url.toString(), 'https://log.example/x');
  assert.equal(policy.witnesses[0].url.toString(), 'not-a-url');
  const strict = parseTlogPolicy(policyBytes, { countMlDsa44: true });
  assert.deepEqual(strict.groups.map(group => [group.name.toString(), group.threshold, group.members.map(String)]), [['X', 2, ['A', 'B', 'D']]]);
  assert.equal(strict.logs[0].url, null);
  strict.quorum.write('N');
  strict.groups[0].members[0].write('Q');
  assert.throws(() => { strict.groups[0].threshold = 0; }, TypeError);
  assert.throws(() => { strict.quorumNone = true; }, TypeError);
  const alone = expandNote(vector, byID('tlog-policy-checkpoint-one-of-three').note);
  assert.throws(() => verifyCheckpointPolicy(alone, strict, accepted.settings), { code: 'TLOG_POLICY_QUORUM_NOT_MET' });
  assert.equal(verifyCheckpointPolicy(note, strict, accepted.settings).quorum.toString(), 'X');
});

test('verification accepts only a parsed policy and explicit times', () => {
  const policy = parseTlogPolicy(policyBytes);
  for (const value of [undefined, null, 'quorum none\n', policyBytes, { ...policy }, new Proxy(policy, {})])
    assert.throws(() => verifyCheckpointPolicy(note, value, accepted.settings), { code: 'TLOG_POLICY' });
  for (const settings of [undefined, {}, { at: -1 }, { at: 1.5 }, { at: 1700000100n }, { at: 1700000100, maxAge: -1 },
    { at: 1700000100, maxAge: null }, { at: 1700000100, maxFutureSkew: '30' }])
    assert.throws(() => verifyCheckpointPolicy(note, policy, settings), { code: 'TLOG_POLICY_TIME' });
  assert.throws(() => verifyCheckpointPolicy(Buffer.from(note), policy, accepted.settings), { code: 'CHECKPOINT_ENCODING' });
});

test('the result does not carry extension lines', () => {
  const item = byID('tlog-policy-checkpoint-extension-line-ed25519-log');
  const result = verifyCheckpointPolicy(expandNote(vector, item.note), parseTlogPolicy(expandPolicy(vector.vkeys, item.policy)), item.settings);
  assert.deepEqual(Object.keys(result).sort(), ['logs', 'notCounted', 'origin', 'quorum', 'quorumNone', 'root', 'size', 'witnesses']);
});
