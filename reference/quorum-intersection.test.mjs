import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { quorumIntersection } from './quorum-intersection.mjs';
import { policyOf, runFork, runPolicy } from './quorum-intersection-fixtures.mjs';
import { admittedPolicy, quorumMet } from './tlog-policy.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/quorum-intersection.json', import.meta.url)));
const pick = (item, fields) => Object.fromEntries(fields.map(field => [field, item[field]]));

assert.deepEqual([vector.cases.length, vector.forks.length], [43, 4]);
for (const item of vector.cases) test(item.id, () => {
  const outcome = runPolicy(vector, item);
  assert.deepEqual(outcome, pick(item, ['minKeys', 'minNames', 'quorumNone', 'first', 'second', 'common']));
  // Each set of the pair meets the quorum, and no set without one of its members does.
  const admitted = admittedPolicy(policyOf(vector, item.policy));
  for (const set of [outcome.first, outcome.second]) {
    assert.ok(quorumMet(admitted, set));
    for (const left of set) assert.ok(!quorumMet(admitted, set.filter(name => name !== left)));
  }
});
for (const item of vector.forks) test(item.id, async () => assert.deepEqual(await runFork(vector, item), pick(item, ['minKeys', 'results', 'comparison'])));

test('the lists name each key as the policy reports do', () => {
  const policy = policyOf(vector, vector.cases.find(({ id }) => id.endsWith('-two-of-three')).policy), { first, second, common } = quorumIntersection(policy);
  const [a, b, c] = policy.witnesses.map(({ name, keyName, keyIDHex, algorithm }) => ({ name, keyName, keyIDHex, algorithm }));
  assert.deepEqual([first, second, common], [[a, b], [a, c], [a]]);
  // A caller that changes a result does not change the next one.
  first[0].name[0] ^= 1;
  assert.deepEqual(quorumIntersection(policy).first, [policy.witnesses[0], policy.witnesses[1]].map(({ name, keyName, keyIDHex, algorithm }) => ({ name, keyName, keyIDHex, algorithm })));
});

test('only a parsed policy is accepted', () => {
  const policy = policyOf(vector, vector.cases[0].policy);
  for (const value of [undefined, null, {}, { ...policy }, new Proxy(policy, {})]) assert.throws(() => quorumIntersection(value), { code: 'TLOG_POLICY' });
});
