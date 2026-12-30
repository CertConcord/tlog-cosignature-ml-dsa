import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { ed25519KeyID, processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { mlDsa87KeyID } from './extension.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const at = 1700000100, origin = 'log.example/validation', witnessName = 'witness.example/validation';
const url = 'https://witness.example';
const log = generateKeyPairSync('ed25519'), witness = generateKeyPairSync('ml-dsa-87');
const logID = ed25519KeyID(origin, log.publicKey);
const empty = createHash('sha256').digest(), root = createHash('sha256').update('entry').digest();
const line = (name, bytes) => `— ${name} ${bytes.toString('base64')}\n`;
const signature = (key, input) => sign(null, input, key.privateKey);
const admitted = (name = witnessName) => ({ name, publicKey: witness.publicKey, at,
  logKeys: () => [{ name: origin, publicKey: log.publicKey }],
  latest: () => ({ size: 0n, timestamp: 0n, root: empty }), sign: input => signature(witness, input) });
const options = { clock: () => at, readTile: () => assert.fail('unexpected tile read'), signal: new AbortController().signal };

function signedNote(extension = '') {
  const body = `${origin}\n1\n${root.toString('base64')}\n${extension}`;
  return body + '\n' + line(origin, Buffer.concat([logID, signature(log, Buffer.from(body))]));
}

const request = 'old 0\n\n' + signedNote();
const logVerifier = Buffer.concat([Buffer.from([1]), log.publicKey.export({ format: 'raw-public' })]).toString('base64');
function policy(name) {
  const witnessVerifier = mlDsa87WitnessVerifierKey(witnessName, witness.publicKey);
  return parseTlogPolicy(Buffer.from(`log ${origin}+${logID.toString('hex')}+${logVerifier}\nwitness ${name} ${witnessVerifier} ${url}\nquorum ${name}\n`, 'latin1'));
}

test('the add-checkpoint client accepts a witness name containing U+FEFF', async ({ mock }) => {
  const key = admitted('witness\ufeff.example/validation');
  const reply = processAddCheckpoint(request, key);
  assert.equal(reply.status, 200);
  const send = mock.method(globalThis, 'fetch', async () => new Response(reply.body));
  assert.equal((await postAddCheckpoint(url, request, key)).line, reply.body);
  assert.equal(send.mock.callCount(), 1);
});

test('witness views accept a Buffer prefix key for a name that is not UTF-8', async ({ mock }) => {
  const name = Buffer.from([0xff]);
  const readerPolicy = policy(name.toString('latin1'));
  const reply = processAddCheckpoint(request, admitted());
  assert.equal(reply.status, 200);
  const send = mock.method(globalThis, 'fetch', async () => new Response(reply.record.monitorNote));
  const compare = prefixes => compareWitnessViews(signedNote(), readerPolicy, { ...options, prefixes });
  const view = await compare(new Map([[name, url]]));
  assert.deepEqual([view.result, view.witnesses[0].name, view.witnesses[0].result], ['CONSISTENT', name, 'VALID']);
  await assert.rejects(compare(new Map([['\u00ff', url]])), { code: 'WITNESS_VIEWS_SETTINGS' });
  assert.equal(send.mock.callCount(), 1);
});

test('witness views refuse duplicate prefix names across string and Buffer keys', async ({ mock }) => {
  const send = mock.method(globalThis, 'fetch', async () => new Response(null, { status: 404 }));
  const note = signedNote(), readerPolicy = policy('w');
  const compare = entries => compareWitnessViews(note, readerPolicy, { ...options, prefixes: new Map(entries) });
  const name = Buffer.from('w');
  const result = await compare([[name, url]]);
  assert.equal(result.witnesses[0].result, 'WITNESS_NO_CHECKPOINT');
  await assert.rejects(compare([[name, url], ['w', url]]), { code: 'WITNESS_VIEWS_SETTINGS' });
  await assert.rejects(compare([['w', url], [name, url]]), { code: 'WITNESS_VIEWS_SETTINGS' });
  await assert.rejects(compare([[name, url], [Buffer.from(name), url]]), { code: 'WITNESS_VIEWS_SETTINGS' });
  assert.equal(send.mock.callCount(), 1);
});

test('witness collection sends a request at the byte limit and refuses one byte more locally', async ({ mock }) => {
  const limit = 1048576;
  const width = limit - Buffer.byteLength(request) - 1;
  const readerPolicy = policy('w');
  const send = mock.method(globalThis, 'fetch', async (_, { body }) => {
    const reply = processAddCheckpointBytes(body, admitted());
    return new Response(reply.body, { status: reply.status });
  });
  const atLimit = await collectWitnessLines(signedNote('x'.repeat(width) + '\n'), readerPolicy, options);
  assert.equal(atLimit.witnesses[0].result, 'WITNESS_NO_SPACE');
  assert.equal(send.mock.calls[0].arguments[1].body.length, limit);

  const tooLarge = await collectWitnessLines(signedNote('x'.repeat(width + 1) + '\n'), readerPolicy, options);
  assert.equal(tooLarge.witnesses[0].result, 'ADD_CHECKPOINT_REQUEST');
  assert.equal(send.mock.callCount(), 1);
});

test('a five-byte payload with the admitted key ID refuses the response', async ({ mock }) => {
  const key = admitted();
  const reply = processAddCheckpoint(request, key);
  assert.equal(reply.status, 200);
  const id = mlDsa87KeyID(key.name, key.publicKey);
  const short = line(key.name, Buffer.concat([id, Buffer.alloc(1)]));
  const otherID = Buffer.from(id);
  otherID[0] ^= 1;
  const ignored = line(key.name, Buffer.concat([otherID, Buffer.alloc(1)]));
  const send = mock.method(globalThis, 'fetch', async () => new Response(ignored + reply.body));
  assert.equal((await postAddCheckpoint(url, request, key)).line, reply.body);
  send.mock.mockImplementation(async () => new Response(short + reply.body));
  await assert.rejects(postAddCheckpoint(url, request, key), { code: 'ADD_CHECKPOINT_RESPONSE' });
});

test('a payload containing only the admitted key ID refuses the response', async ({ mock }) => {
  const key = admitted();
  const reply = processAddCheckpoint(request, key);
  assert.equal(reply.status, 200);
  const short = line(key.name, mlDsa87KeyID(key.name, key.publicKey));
  mock.method(globalThis, 'fetch', async () => new Response(short + reply.body));
  await assert.rejects(postAddCheckpoint(url, request, key), { code: 'ADD_CHECKPOINT_RESPONSE' });
});

for (const [label, head] of [
  ['old size above the checkpoint size', 'old 2\n'],
  ['nonempty proof from old size zero', `old 0\n${empty.toString('base64')}\n`],
]) test(`the add-checkpoint client refuses ${label} before sending`, async ({ mock }) => {
  const send = mock.method(globalThis, 'fetch', async (_, { body }) => {
    const reply = processAddCheckpointBytes(body, admitted());
    return new Response(reply.body, { status: reply.status });
  });
  await assert.rejects(postAddCheckpoint(url, head + '\n' + signedNote(), admitted()), { code: 'ADD_CHECKPOINT_REQUEST' });
  assert.equal(send.mock.callCount(), 0);
});

// Alone, so that no second line of the key can be the reason.
test('a line of the admitted key alone with 12 payload bytes or less refuses the response', async ({ mock }) => {
  const key = admitted(), id = mlDsa87KeyID(key.name, key.publicKey), stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  const send = mock.method(globalThis, 'fetch', async () => new Response(null, { status: 500 }));
  for (const [rest, code] of [[Buffer.alloc(0), 'ADD_CHECKPOINT_RESPONSE'], [stamp, 'ADD_CHECKPOINT_RESPONSE'],
    [Buffer.concat([stamp, Buffer.alloc(1)]), 'ADD_CHECKPOINT_SIGNATURE']]) {
    const only = line(key.name, Buffer.concat([id, rest]));
    send.mock.mockImplementation(async () => new Response(only));
    await assert.rejects(postAddCheckpoint(url, request, key), { code });
  }
});
