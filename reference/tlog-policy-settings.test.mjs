import assert from 'node:assert/strict';
import test from 'node:test';
import { parseTlogPolicy } from './tlog-policy.mjs';

test('null as the settings of a policy is refused with the settings code', () => {
  assert.throws(() => parseTlogPolicy(Buffer.from('quorum none\n'), null), { code: 'TLOG_POLICY_SETTINGS' });
});
