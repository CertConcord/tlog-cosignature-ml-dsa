import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { processSignSubtreeBytes } from './http.mjs';
import { verifySubtreeSignatures } from './subtree-collect.mjs';
import { policyOf } from './subtree-collect-fixtures.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { entries, materials, requestOf, runCase, runCollect, settingsOf, sha, withoutSetting } from './subtree-previous-key-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/subtree-previous-key.json')), all = materials(vector);
const byID = id => [...vector.cases, ...vector.collectCases].find(item => item.id === 'subtree-previous-key-' + id);
const pick = (item, fields) => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

for (const item of vector.cases) test(item.id, () => {
  assert.equal(sha(requestOf(all, item)), item.requestSha256);
  for (const run of Object.values(entries)) {
    assert.deepEqual(runCase(all, item, run), pick(item, ['expected', 'calls', 'signedInputSha256', 'responseSha256']));
    assert.equal(runCase(all, withoutSetting(item), run).expected, item.withoutSetting);
  }
});
for (const item of vector.collectCases) test(item.id, async () => {
  const { outcome } = await runCollect(all, item);
  assert.deepEqual(outcome, pick(item, ['statuses', 'calls', 'quorumMet', 'witnesses', 'signatures']));
  assert.equal(item.expected, outcome.quorumMet ? 'QUORUM' : 'NO_QUORUM');
  await checkCountingDefault(item.id, outcome, async () => (await runCollect(all, item)).outcome);
});

test('the source vectors of the previous key are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest);
});

test('only a request with a line of the old key is accepted by the setting alone', () => {
  const added = vector.cases.filter(item => item.expected === 'HTTP_200' && item.withoutSetting !== 'HTTP_200');
  assert.deepEqual(added.map(({ line, calls }) => [line, calls.join()]), [['n13-w1', '0,1'], ['one-witness44', '0,1'], ['one-witness44', '0,1']]);
});

test('a signature of the old key stays valid after the setting is removed', async () => {
  for (const kind of ['mldsa87', 'mldsa44']) {
    const item = byID(`collect-${kind}-reader-lists-old`), { result } = await runCollect(all, item);
    assert.equal((await runCollect(all, withoutSetting(item))).outcome.quorumMet, false);
    const counting = countingForCase(item.id);
    const verified = verifySubtreeSignatures(result.subtree, result.signatures, policyOf(all, item.policy, undefined, counting));
    assert.equal(removeCountMarker(verified, counting).quorumMet, true);
  }
});

test('the setting is read once and a later change of it has no effect', () => {
  for (const [id, index] of [['mldsa87-old-line', 1], ['mldsa87-new-line', 0], ['mldsa44-old-line', 1]]) for (const run of Object.values(entries)) {
    const item = byID(id), record = { calls: [0, 0] }, { previousKey, ...settings } = settingsOf(all, item, record), reads = [];
    const once = (target, name, value) => Object.defineProperty(target, name, { enumerable: true, configurable: true, get() { reads.push(name); return value; } });
    const setting = {};
    once(setting, 'publicKey', previousKey.publicKey);
    once(setting, 'sign', previousKey.sign);
    once(settings, 'previousKey', setting);
    // The origin callback runs after the key is selected and before a signer is called.
    settings.originKnown = () => {
      Object.defineProperty(settings, 'previousKey', { value: null });
      for (const name of ['publicKey', 'sign']) Object.defineProperty(setting, name, { value: undefined });
      return true;
    };
    const { status, body } = run(requestOf(all, item), settings);
    assert.deepEqual([status, sha(body), reads.sort()], [200, item.responseSha256, ['previousKey', 'publicKey', 'sign']]);
    assert.equal(record.calls[index], 1);
  }
});

test('the byte entry refuses a body that is no text before it judges the setting', () => {
  const settings = settingsOf(all, byID('previous-key-is-null'), { calls: [0, 0] });
  for (const body of [Buffer.from([0xff]), Buffer.alloc(1048577, 0x61)])
    assert.deepEqual(processSignSubtreeBytes(body, settings), { status: 400, body: '' });
  assert.throws(() => processSignSubtreeBytes(Buffer.from('a'), settings), { code: 'SUBTREE_POLICY' });
});
