import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { subtreeInput, verifyCosignature } from './extension.mjs';
import { buildNote, identifiers, runCase } from './role-identifiers-fixtures.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/role-identifiers.json', import.meta.url)));
const byID = id => vector.cases.find(item => item.id === 'role-id-' + id);
const fields = ['expected', 'noteSha256', 'signerCalls', 'requests', 'monitorNoteSha256', 'counted'];
const recorded = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.equal(vector.cases.length, 35);
for (const item of vector.cases) test(item.id, async () => assert.deepEqual(await runCase(vector, item), recorded(item)));

test('each party has two different identifiers', () => {
  for (const { name, spkiHex, keyIDHex, keyHintHex } of Object.values(vector.parties)) {
    const key = createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
    assert.equal(identifiers['key-id'](name, key).toString('hex'), keyIDHex);
    assert.equal(identifiers.hint(name, key).toString('hex'), keyHintHex);
    assert.notEqual(keyIDHex, keyHintHex);
  }
});

test('every refused identifier has an accepted case that differs in the identifier only', () => {
  const swapped = vector.cases.filter(item => item.identifier === (item.role === 'log' ? 'hint' : 'key-id'));
  assert.equal(swapped.length, 15);
  for (const item of swapped) {
    const right = item.role === 'log' ? 'key-id' : 'hint';
    const accepted = vector.cases.find(other => other.id === item.id.replace(new RegExp(`-${item.identifier}$`), `-${right}`));
    assert(['VALID', 'HTTP_200'].includes(accepted.expected) && !['VALID', 'HTTP_200'].includes(item.expected), item.id);
    if (!item.lines) continue;
    const [a, b] = [accepted, item].map(value => parseCheckpointEnvelope(buildNote(vector, value)));
    assert.equal(a.body, b.body);
    assert.deepEqual(a.signatures.map(({ name, signature }) => [name, signature]), b.signatures.map(({ name, signature }) => [name, signature]));
    assert.equal(a.signatures.filter((line, index) => !line.keyID.equals(b.signatures[index].keyID)).length, 1);
  }
});

test('the signed input has no role and no identifier', () => {
  const { k } = vector.parties;
  const key = createPublicKey({ key: Buffer.from(k.spkiHex, 'hex'), format: 'der', type: 'spki' });
  const context = { name: k.name, origin: k.name, start: 0n, end: 1n, root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(vector.signatures['k-log'].timestamp) };
  assert(verifyCosignature(context, Buffer.from(vector.signatures['k-log'].base64, 'base64'), key));
  const input = subtreeInput(context);
  for (const hex of [k.keyIDHex, k.keyHintHex]) assert(!input.includes(Buffer.from(hex, 'hex')));
});

test('a line under the identifier of the other role is neither retained nor counted', () => {
  const log = byID('log-both-identifiers-counted-once');
  const [swapped, right] = log.lines.map(line => buildNote(vector, { log: 'k', lines: [line] }).split('\n\n')[1]);
  const reply = buildNote(vector, { log: 'k', lines: ['w-reply-k/hint'] }).split('\n\n')[1];
  const head = buildNote(vector, { log: 'k', lines: [] });
  assert.equal(createHash('sha256').update(head + right + reply).digest('hex'), log.monitorNoteSha256);
  assert.notEqual(swapped, right);
  assert.deepEqual(byID('witness-both-identifiers-counted-once').counted, { logs: ['log.example/l'], witnesses: ['party.example/k'] });
});
