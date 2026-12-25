import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { expandPolicy } from './tlog-policy-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-policy-octets.json', import.meta.url)));

for (const item of vector.cases) test(item.id, () => {
  const bytes = expandPolicy(vector.vkeys, item.policy);
  assert.equal(createHash('sha256').update(bytes).digest('hex'), item.policySha256);
  let code = 'VALID', policy;
  try { policy = parseTlogPolicy(bytes); } catch (error) { code = error.code; }
  assert.equal(code, item.expected);
  if (item.logUrlHex) assert.equal(policy.logs[0].url.toString('hex'), item.logUrlHex);
});
