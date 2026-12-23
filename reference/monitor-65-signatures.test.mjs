import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { parseAddCheckpointRequest, processAddCheckpoint, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseCheckpointEnvelope, parseMonitorCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/monitor-65-signatures.json', import.meta.url)));
const source = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const frozen = field => Buffer.from(vector[field + 'Utf8Hex'], 'hex');
const witnessPublic = createPublicKey({ key: Buffer.from(vector.witnessSpkiHex, 'hex'), format: 'der', type: 'spki' });
const logKeys = vector.logSpkiHex.map(value => ({ name: vector.origin,
  publicKey: createPublicKey({ key: Buffer.from(value, 'hex'), format: 'der', type: 'spki' }) }));
const responsePayload = Buffer.from(/^— \S+ (\S+)\n$/u.exec(frozen('response').toString('utf8'))[1], 'base64');
const witness = { name: vector.witnessName, publicKey: witnessPublic, at: vector.at };

test('frozen 64-log input and 65-line monitor byte boundaries', () => {
  for (const field of ['request64', 'request65', 'response', 'monitor65', 'monitor66']) {
    const bytes = frozen(field);
    assert.equal(bytes.length, vector[field + 'Bytes']);
    assert.equal(sha(bytes), vector[field + 'Sha256']);
  }
  assert.deepEqual(frozen('response'), Buffer.from(source.cases.find(item => item.id === vector.sourceCase).responseUtf8Hex, 'hex'));
  assert.equal(parseAddCheckpointRequest(frozen('request64').toString('utf8')).checkpoint.signatures.length, 64);
  assert.throws(() => parseAddCheckpointRequest(frozen('request65').toString('utf8')), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
  assert.throws(() => parseCheckpointEnvelope(frozen('monitor65').toString('utf8')), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
  assert.equal(parseMonitorCheckpointEnvelope(frozen('monitor65').toString('utf8')).signatures.length, 65);
  assert.throws(() => parseMonitorCheckpointEnvelope(frozen('monitor66').toString('utf8')), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
});

test('real POST and GET retain all 64 log signatures and one witness signature', async () => {
  let stored = null, signCalls = 0;
  const received = [];
  const server = createServer(async (request, response) => {
    if (request.method === 'POST' && request.url === '/add-checkpoint') {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const bytes = Buffer.concat(chunks);
      received.push(bytes);
      const result = processAddCheckpoint(bytes.toString('utf8'), {
        ...witness, logKeys: () => logKeys, latest: () => ({ size: 0n, timestamp: 0n }),
        sign: () => { signCalls++; return responsePayload.subarray(12); },
      });
      response.statusCode = result.status;
      if (result.record) stored = result.record.monitorNote;
      response.end(result.body);
      return;
    }
    if (request.method === 'GET') {
      const result = processMonitorCheckpoint(request.url.slice(1), () => stored);
      response.statusCode = result.status;
      response.end(result.body);
      return;
    }
    response.statusCode = 405; response.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}`;
    const signed = await postAddCheckpoint(prefix, frozen('request64').toString('utf8'), witness);
    assert.equal(signed.status, 200);
    assert.deepEqual(Buffer.from(signed.line), frozen('response'));
    assert.equal(signCalls, 1);
    assert.deepEqual(received, [frozen('request64')]);
    assert.deepEqual(Buffer.from(stored), frozen('monitor65'));
    const monitored = await getMonitorCheckpoint(prefix, vector.origin, witness, logKeys);
    assert.equal(monitored.status, 200);
    assert.deepEqual(Buffer.from(monitored.note), frozen('monitor65'));
    assert.equal(monitored.size, 7n);
    assert.equal(monitored.root.toString('hex'), vector.rootHex);
    const rejected = await fetch(prefix + '/add-checkpoint', { method: 'POST', body: frozen('request65') });
    assert.equal(rejected.status, 400);
    assert.equal(await rejected.text(), '');
    assert.equal(signCalls, 1);
    assert.deepEqual(received[1], frozen('request65'));
    stored = frozen('monitor66').toString('utf8');
    await assert.rejects(getMonitorCheckpoint(prefix, vector.origin, witness, logKeys),
      { code: 'MONITOR_RESPONSE', cause: 'CHECKPOINT_SIGNATURE_LIMIT' });
  } finally { server.close(); }
});
