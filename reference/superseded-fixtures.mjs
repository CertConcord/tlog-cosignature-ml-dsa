import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { readFileSync } from 'node:fs';
import { publishCheckpoint } from './tlog-publish.mjs';

const index = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url), 'utf8'));
const entries = new Map(index.entries.map(entry => [entry.id, entry]));
const options = new Map(index.options.flatMap(({ ids, option }) =>
  ids.map(id => [`${Object.keys(option)[0]}:${id}`, Object.freeze(option)])));
const countingDefault = new AsyncLocalStorage();

export function presentCase(item) {
  const entry = entries.get(item.id);
  if (!entry) return item;
  const result = { ...item, ...entry.now };
  for (const member of Object.keys(entry.earlier)) if (!Object.hasOwn(entry.now, member)) delete result[member];
  return result;
}

export function checkPresent(item, outcome) {
  const entry = entries.get(item.id);
  if (!entry) return;
  for (const [key, expected] of Object.entries(entry.now)) assert.deepEqual(outcome[key], expected);
  for (const key of Object.keys(entry.earlier)) if (!Object.hasOwn(entry.now, key)) assert.equal(outcome[key], undefined);
}

// These recorded results are the same with and without ML-DSA-44 counted. The option is not
// needed, so the index does not list them, and they are checked both ways.
const sameBothWays = new Set([
  'key-rotation-witness-any-group-new-key-and-other-witness',
  'key-rotation-witness-policy-lists-old-new-key-signs',
  'line-limit-quorum-one-byte-less-than-the-fewest',
  'line-limit-quorum-the-fewest-lines',
  'subtree-previous-key-collect-mldsa44-reader-lists-both',
  'subtree-previous-key-collect-mldsa44-reader-lists-both-without-the-setting',
  'subtree-previous-key-collect-mldsa44-reader-lists-old-without-the-setting',
  'tlog-policy-checkpoint-nested-second-group-missing',
  'tlog-policy-checkpoint-same-witness-under-two-ids',
  'tlog-proof-policy-before-index',
  'tlog-proof-witness-quorum-missing',
  'tlog-proof-witnesses-stale',
  'witness-views-mldsa44-witness-line-and-ed25519-log-line',
]);

export function countingForCase(id) {
  const forced = countingDefault.getStore();
  if (forced === 'counted') return Object.freeze({ countMlDsa44: true });
  return forced === 'default' ? undefined : options.get(`countMlDsa44:${id}`);
}

export async function checkCountingDefault(id, expected, replay) {
  if (sameBothWays.has(id)) assert.deepEqual(await countingDefault.run('counted', replay), expected, `${id}: with ML-DSA-44 counted`);
  if (!countingForCase(id)) return;
  const actual = await countingDefault.run('default', replay);
  assert.notDeepEqual(actual, expected, `${id}: the recorded members also match with default counting`);
}

export async function publishForCase(id, note, policy, settings, store) {
  const option = options.get(`largerTreeNotCompared:${id}`);
  if (!option) return publishCheckpoint(note, policy, settings, store);
  const unused = () => assert.fail(`${id}: store reached without publication mode`);
  await assert.rejects(publishCheckpoint(note, policy, settings, { read: unused, replace: unused }), { code: 'TLOG_PUBLISH_SETTINGS' });
  try {
    return await publishCheckpoint(note, policy, { ...settings, ...option }, store);
  } catch (error) {
    assert.notEqual(error.code, 'TLOG_PUBLISH_SETTINGS', `${id}: the option does not change the settings refusal`);
    throw error;
  }
}
