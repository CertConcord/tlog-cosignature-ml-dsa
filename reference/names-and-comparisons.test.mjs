import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { noteOf, policyOf, runCase, sourceVectors } from './names-and-comparisons-fixtures.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/names-and-comparisons.json', import.meta.url)));

assert.deepEqual(vector.sourceVectors, sourceVectors);
assert.equal(new Set(vector.cases.map(({ id }) => id)).size, vector.cases.length);
for (const { id, expected, details, input } of vector.cases) test(id, { timeout: 60000 }, async () => {
  const replay = () => runCase(vector, { ...input, id });
  const recorded = { expected, ...details };
  assert.deepEqual(await replay(), recorded);
  await checkCountingDefault(id, recorded, async () => {
    try { return await replay(); } catch (error) {
      if (error.code !== 'TLOG_POLICY_QUORUM_UNREACHABLE') throw error;
      return { expected: error.code };
    }
  });
});

test('publication accepts 16 attempts and refuses 17 with a valid mode', async () => {
  const { input } = vector.cases.find(({ id }) => id === 'names-and-comparisons-publish-attempts-17');
  const note = noteOf(vector, input.next), policy = policyOf(vector, input.policy);
  const settings = { clock: () => vector.at, largerTreeNotCompared: true };
  const calls = [], store = {
    read: () => { calls.push('read'); return null; },
    replace: () => { calls.push('replace'); return true; },
  };
  assert.equal((await publishCheckpoint(note, policy, { ...settings, attempts: 16 }, store)).published, true);
  assert.deepEqual(calls.splice(0), ['read', 'replace']);
  await assert.rejects(publishCheckpoint(note, policy, { ...settings, attempts: 17 }, store), { code: 'TLOG_PUBLISH_SETTINGS' });
  assert.deepEqual(calls, []);
});
