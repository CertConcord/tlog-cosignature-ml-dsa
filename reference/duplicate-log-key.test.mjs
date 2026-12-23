import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { logSignatureStatus, processAddCheckpoint } from './add-checkpoint.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/duplicate-log-key.json', import.meta.url)));
const source = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const frozen = field => Buffer.from(vector[field], 'hex');
const request = frozen('requestUtf8Hex');
const response = frozen('responseUtf8Hex');
const monitor = frozen('monitorNoteUtf8Hex');
const historical = frozen('duplicateNoteUtf8Hex');
const witnessPublic = createPublicKey({ key: Buffer.from(source.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(source.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });
const logKey = { name: source.log.origin, publicKey: logPublic };
const payload = Buffer.from(/^— \S+ (\S+)\n$/u.exec(response.toString('utf8'))[1], 'base64');

test('frozen request, response and positive and negative monitor notes', () => {
  assert.equal(sha(request), vector.requestSha256);
  assert.equal(sha(response), vector.responseSha256);
  assert.equal(sha(frozen('logLineUtf8Hex')), vector.logLineSha256);
  assert.equal(sha(monitor), vector.monitorNoteSha256);
  assert.equal(sha(historical), vector.duplicateNoteSha256);
  assert.deepEqual(response, Buffer.from(source.cases.find(item => item.id === vector.sourceCase).responseUtf8Hex, 'hex'));
  assert.equal(parseCheckpointEnvelope(monitor.toString('utf8')).signatures.length, 2);
  assert.throws(() => parseCheckpointEnvelope(historical.toString('utf8')), { code: 'CHECKPOINT_DUPLICATE_SIGNATURE' });
});

for (const item of vector.cases.filter(item => item.expected === 'VALID')) {
  test(`retained monitor note: ${item.id}`, () => {
    const keys = Array(item.trustedKeyCount).fill(logKey);
    const result = processAddCheckpoint(request.toString('utf8'), {
      name: source.witness.name, publicKey: witnessPublic, at: source.witness.at,
      logKeys: () => keys, latest: () => ({ size: 0n, timestamp: 0n }),
      sign: () => payload.subarray(12),
    });
    assert.equal(result.status, 200);
    assert.deepEqual(Buffer.from(result.body), response);
    assert.deepEqual(Buffer.from(result.record.monitorNote), monitor);
    assert.equal(parseCheckpointEnvelope(result.record.monitorNote).signatures.length, 2);
    assert.equal(logSignatureStatus(parseCheckpointEnvelope(request.toString('utf8').split('\n\n').slice(1).join('\n\n')), keys).lines.length, 1);
  });
}

test('monitor HTTP accepts the retained line and rejects historical duplicate bytes', async () => {
  const paths = [];
  const server = createServer((request, response) => {
    paths.push(request.url);
    response.end(request.url.startsWith('/historical/') ? historical : monitor);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}`;
    const admitted = { name: source.witness.name, publicKey: witnessPublic, at: source.witness.at };
    const keys = [logKey, logKey];
    const accepted = await getMonitorCheckpoint(prefix + '/retained', source.log.origin, admitted, keys);
    assert.equal(accepted.status, 200);
    assert.deepEqual(Buffer.from(accepted.note), monitor);
    await assert.rejects(getMonitorCheckpoint(prefix + '/historical', source.log.origin, admitted, keys),
      { code: 'MONITOR_RESPONSE', cause: 'CHECKPOINT_DUPLICATE_SIGNATURE' });
    assert.equal(paths.length, 2);
    assert.equal(paths[0].replace('/retained/', '/historical/'), paths[1]);
  } finally { server.close(); }
});
