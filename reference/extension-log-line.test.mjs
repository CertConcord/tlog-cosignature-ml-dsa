import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/extension-log-line.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const keys = Object.fromEntries(Object.entries(vector.keys).map(([label, spki]) =>
  [label, createPublicKey({ key: Buffer.from(spki, 'hex'), format: 'der', type: 'spki' })]));
const { origin, witnessName, at } = vector;
const emitted = Buffer.from(vector.lines.witness.slice(vector.lines.witness.lastIndexOf(' ') + 1, -1), 'base64').subarray(12);
const byID = new Map(vector.cases.map(item => [item.id, item]));
assert.equal(byID.size, 120);

async function monitor(text, logKeys) {
  const server = createServer((request, response) => { response.writeHead(200); response.end(text); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let result;
  try {
    result = await getMonitorCheckpoint(`http://127.0.0.1:${server.address().port}/witness`, origin,
      { name: witnessName, publicKey: keys.witness, at }, logKeys);
  } catch (error) { return error.code; } finally { await new Promise(resolve => server.close(resolve)); }
  assert.equal(result.note, text);
  return 'VALID';
}

for (const item of vector.cases) {
  test(`log line beside extension lines: ${item.id}`, async () => {
    const isMonitor = item.entry === 'getMonitorCheckpoint';
    const text = `${isMonitor ? '' : 'old 0\n\n'}${vector.bodies[item.extension]}\n${item.lines.map(line => vector.lines[line]).join('')}`;
    assert.equal(Buffer.byteLength(text), item.wireBytes);
    assert.equal(sha(Buffer.from(text, 'utf8')), item.wireSha256);
    const logKeys = item.logKeys.map(label => ({ name: origin, publicKey: keys[label] }));
    let signerCalls = 0, actual;
    if (isMonitor) actual = await monitor(text, logKeys);
    else {
      const settings = { name: witnessName, publicKey: keys.witness, at, logKeys: () => logKeys, latest: () => ({ size: 0n, timestamp: 0n }),
        sign: () => { signerCalls++; return emitted; } };
      const result = item.entry === 'processAddCheckpoint' ? processAddCheckpoint(text, settings)
        : processAddCheckpointBytes(Buffer.from(text, 'utf8'), settings);
      actual = `HTTP_${result.status}`;
      assert.equal(result.body, result.status === 200 ? vector.lines.witness : '');
      if (result.status === 200 && item.monitorNoteSha256)
        assert.equal(sha(Buffer.from(result.record.monitorNote, 'utf8')), item.monitorNoteSha256);
    }
    assert.equal(actual, item.expected);
    assert.equal(signerCalls, item.signerCalls);
    const accepted = isMonitor ? 'VALID' : 'HTTP_200';
    if (item.expected === accepted) assert.equal(item.control, undefined);
    else assert(byID.get(item.control).expected === accepted && byID.get(item.control).entry === item.entry);
  });
}
