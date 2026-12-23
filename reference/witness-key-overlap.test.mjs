import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { old44Line, requestText, runCase, settingsOf, sha } from './witness-key-overlap-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/witness-key-overlap.json'));
const byID = id => vector.cases.find(item => item.id === 'witness-overlap-' + id);
const fields = ['requestSha256', 'expected', 'signerCalls', 'body', 'responseSha256', 'responseLines', 'monitorSha256', 'monitorBytes', 'record', 'readers'];
const recorded = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.equal(vector.cases.length, 29);
for (const item of vector.cases) test(item.id, async () => assert.deepEqual(await runCase(vector, item), recorded(item)));

test('the source vectors of the witness key overlap cases are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

test('a request refused before signing calls neither signer', () => {
  const refused = vector.cases.filter(item => !['HTTP_200', 'ADD_CHECKPOINT_SIGNER_SIGNATURE'].includes(item.expected));
  assert.equal(refused.length, 18);
  for (const item of refused) assert.deepEqual(item.signerCalls, [0, 0], item.id);
});

test('the new line comes first and the previous line is the stored ML-DSA-44 line', () => {
  const item = byID('mldsa44-to-mldsa87');
  const { body, record } = processAddCheckpoint(requestText(item), settingsOf(vector, item, [0, 0]));
  const single = processAddCheckpoint(requestText(item), { ...settingsOf(vector, item, [0, 0]), previousKey: undefined });
  assert.equal(body, single.body + old44Line);
  assert.equal(record.monitorNote, single.record.monitorNote + old44Line);
  assert.equal(sha(single.body), byID('without-previous-key').responseSha256);
});

test('the previous signer gets its own copy of the signed bytes', () => {
  const item = byID('mldsa44-to-mldsa87'), settings = settingsOf(vector, item, [0, 0]), inputs = [];
  const recording = inner => input => { inputs.push(Buffer.from(input)); input.fill(0); return inner(input); };
  const { status } = processAddCheckpoint(requestText(item), { ...settings, sign: recording(settings.sign),
    previousKey: { ...settings.previousKey, sign: recording(settings.previousKey.sign) } });
  assert.equal(status, 200);
  assert.equal(inputs.length, 2);
  assert(inputs[0].equals(inputs[1]) && inputs[0].some(byte => byte !== 0));
});
