import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const read = path => readFileSync(new URL(path, import.meta.url));
const vector = JSON.parse(read('../vectors/future-skew-boundaries.json'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(read('../vectors/subtree-live-sign.json')), vector.sources.sourceLiveVectorSha256);
assert.equal(sha(read('../vectors/monitor-checkpoint.json')), vector.sources.monitorVectorSha256);
assert.equal(sha(read('../vectors/add-checkpoint.json')), vector.sources.addVectorSha256);
const publicKey = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logKey = createPublicKey({ key: Buffer.from(vector.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });
const logKeys = [{ name: vector.log.origin, publicKey: logKey }];
const request = Buffer.from(vector.addRequestHex, 'hex');
assert.equal(sha(request), vector.addRequestSha256);

for (const item of vector.samples) {
  test(`exact future-skew arithmetic: ${item.id}`, async () => {
    assert.equal(BigInt(item.exactUpperBound), BigInt(item.at) + BigInt(item.maxFutureSkew));
    const monitorNote = Buffer.from(item.monitorNoteHex, 'hex');
    const addResponse = Buffer.from(item.addResponseHex, 'hex');
    assert.equal(sha(monitorNote), item.monitorNoteSha256);
    assert.equal(sha(addResponse), item.addResponseSha256);
    const seen = [];
    const server = createServer(async (incoming, response) => {
      const chunks = [];
      for await (const chunk of incoming) chunks.push(chunk);
      seen.push({ method: incoming.method, path: incoming.url, bytes: Buffer.concat(chunks) });
      response.writeHead(200);
      response.end(incoming.method === 'GET' ? monitorNote : addResponse);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const prefix = `http://127.0.0.1:${server.address().port}`;
      const witness = { name: vector.witness.name, publicKey, at: item.at, maxFutureSkew: item.maxFutureSkew };
      const monitorCall = () => getMonitorCheckpoint(`${prefix}/monitor`, vector.log.origin, witness, logKeys);
      const addCall = () => postAddCheckpoint(`${prefix}/add`, request.toString('utf8'), witness);
      if (item.monitorExpected === 'VALID') {
        const result = await monitorCall();
        assert.equal(result.status, 200);
        assert.equal(result.timestamp, BigInt(item.timestamp));
        assert.equal(result.note, monitorNote.toString('utf8'));
      } else {
        await assert.rejects(monitorCall(), { code: item.monitorExpected });
      }
      if (item.addExpected === 'VALID') {
        const result = await addCall();
        assert.equal(result.status, 200);
        assert.equal(result.timestamp, BigInt(item.timestamp));
        assert.equal(result.line, addResponse.toString('utf8'));
      } else {
        await assert.rejects(addCall(), { code: item.addExpected });
      }
      assert.deepEqual(seen.map(value => [value.method, value.path]),
        [['GET', `/monitor/${vector.monitorPath}`], ['POST', '/add/add-checkpoint']]);
      assert.equal(seen[0].bytes.length, 0);
      assert.deepEqual(seen[1].bytes, request);
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });
}
