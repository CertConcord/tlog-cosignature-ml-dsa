import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { buildNote, runCase, verifierKey } from './key-rotation-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/key-rotation.json'));
const byID = id => vector.cases.find(item => item.id === 'key-rotation-' + id);
const fields = ['noteSha256', 'expected', 'signerCalls', 'body', 'monitorNoteSha256', 'previous', 'monitors', 'logs', 'counted'];
const recorded = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.equal(vector.cases.length, 31);
for (const item of vector.cases) test(item.id, async () => {
  const replay = () => runCase(vector, item);
  const expected = recorded(item);
  assert.deepEqual(await replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

test('the old signatures are the stored lines of the tlog-policy vectors', () => {
  const [[path, digest]] = Object.entries(vector.sourceVectors);
  assert.equal(createHash('sha256').update(read(path)).digest('hex'), digest);
  const source = JSON.parse(read(path));
  for (const [id, line] of Object.entries(vector.sourceLines)) assert.equal(vector.lines[id].text, source.lines[line]);
  for (const [id, key] of [['log-old', 'log-ed'], ['log-new', 'log-87'], ['witness-old', 'd44'], ['other-witness', 'b87']])
    assert.equal(verifierKey(vector.keys[id]), source.vkeys[key]);
});

test('the monitor checkpoint holds the log lines that the witness verified', () => {
  const kept = { 'signs-both-witness-admits-old': ['log-old'], 'signs-both-witness-admits-both': ['log-old', 'log-new'], 'signs-both-witness-admits-new': ['log-new'] };
  for (const [id, lines] of Object.entries(kept)) {
    const item = byID('log-' + id), note = buildNote(vector, { ...item, lines: [...lines, item.reply] });
    assert.equal(createHash('sha256').update(note).digest('hex'), item.monitorNoteSha256, id);
  }
});

test('a monitor that admits both log keys accepts every step', () => {
  const accepted = vector.cases.filter(item => item.id.startsWith('key-rotation-log-') && item.expected === 'HTTP_200');
  assert.equal(accepted.length, 7);
  for (const item of accepted) assert.equal(item.monitors.both, 'VALID', item.id);
  assert(accepted.some(item => item.monitors.old !== 'VALID') && accepted.some(item => item.monitors.new !== 'VALID'));
});

test('without the stored state the new key signs the conflicting tree', async () => {
  const conflict = byID('state-refuses-other-root-at-same-size');
  const { id, ...item } = conflict;
  // The stored reply covers another tree, so a call that reaches the signer fails on its signature.
  const empty = await runCase(vector, { ...item, old: 0, state: null });
  assert.equal(empty.expected, 'ADD_CHECKPOINT_SIGNER_SIGNATURE', id);
  assert.equal(empty.signerCalls, 1);
  assert.equal(conflict.signerCalls, 0);
});
