import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase, sourceVectors } from './time-limits-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/time-limits.json', import.meta.url)));
const settings = ['id', 'base', 'at', 'maxFutureSkew', 'maxAge'];
const recorded = item => Object.fromEntries(Object.entries(item).filter(([name]) => !settings.includes(name)));
const outcomes = (base, kind) => vector.cases.filter(item => item.base === base && item.id.startsWith(`time-limits-${base}-${kind}-`)).map(recorded);

assert.equal(vector.cases.length, 257);
for (const item of vector.cases) test(item.id, { timeout: 60000 }, async () => assert.deepEqual(await runCase(vector, item), recorded(item)));

test('the source vectors of the time limits are unchanged', () => assert.deepEqual(vector.sourceVectors, sourceVectors));

test('every value of maxFutureSkew gives one result at the limit and another one after it', () => {
  const bases = Object.keys(vector.bases).filter(base => outcomes(base, 'skew').length > 0);
  assert.equal(bases.length, 26);
  for (const base of bases) {
    const [at, after, ...others] = outcomes(base, 'skew');
    assert.notDeepEqual(at, after, base);
    // The limits of 29 and 31 seconds and the default of 30 seconds behave like the limit of zero.
    assert.deepEqual(others, [at, after, at, after, at, after], base);
  }
});

test('maxAge decides about the line of a received checkpoint and not about a stored one', () => {
  const bases = Object.keys(vector.bases).filter(base => outcomes(base, 'age').length > 0);
  assert.equal(bases.length, 7);
  for (const base of bases) {
    const [at, after, ...others] = outcomes(base, 'age');
    assert.equal(JSON.stringify(at) === JSON.stringify(after), base.includes('stored'), base);
    assert.deepEqual(others, [at, after, at, after, at], base);
  }
});
