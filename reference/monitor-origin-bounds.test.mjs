import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { monitorPath } from './add-checkpoint.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const read = path => readFileSync(new URL(path, import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const vector = JSON.parse(read('../vectors/monitor-origin-bounds.json'));
const monitorBytes = read('../vectors/monitor-checkpoint.json');
assert.equal(sha(monitorBytes), vector.sources.monitorVectorSha256);
const source = JSON.parse(monitorBytes);
const witness = { name: source.witness.name,
  publicKey: createPublicKey({ key: Buffer.from(source.witness.spkiHex, 'hex'), format: 'der', type: 'spki' }),
  at: source.exchanges.at(-1).at };
const logKeys = [{ name: source.log.origin,
  publicKey: createPublicKey({ key: Buffer.from(source.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' }) }];
const originFromUnits = hex => {
  const bytes = Buffer.from(hex, 'hex');
  assert.equal(bytes.length % 2, 0);
  let origin = '';
  for (let i = 0; i < bytes.length; i += 2) origin += String.fromCharCode(bytes.readUInt16BE(i));
  return origin;
};

for (const item of vector.cases) {
  test(`monitor origin bytes: ${item.id}`, async () => {
    const origin = originFromUnits(item.originUtf16beHex);
    const requests = [];
    const server = createServer((request, response) => {
      requests.push({ method: request.method, path: request.url });
      response.writeHead(404);
      response.end();
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const prefix = `http://127.0.0.1:${server.address().port}/monitor`;
      if (item.expected === 'VALID') {
        const bytes = Buffer.from(origin, 'utf8');
        assert.equal(bytes.toString('hex'), item.originUtf8Hex);
        assert.equal(bytes.length, item.utf8Bytes);
        assert.equal(monitorPath(origin), item.pathAscii);
        assert.equal(Buffer.from(item.pathAscii).toString('hex'), item.pathAsciiHex);
        assert.deepEqual(await getMonitorCheckpoint(prefix, origin, witness, logKeys), { status: 404 });
        assert.deepEqual(requests, [{ method: 'GET', path: `/monitor/${item.pathAscii}` }]);
      } else {
        assert.throws(() => monitorPath(origin), { code: item.expected });
        await assert.rejects(getMonitorCheckpoint(prefix, origin, witness, logKeys), { code: item.clientExpected });
        assert.deepEqual(requests, []);
      }
      assert.equal(requests.length, item.sendCount);
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });
}
