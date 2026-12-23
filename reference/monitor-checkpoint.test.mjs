import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { monitorPath, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87KeyID, verifyCosignature } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(sourceBytes), vector.sources.sourceLiveVectorSha256);
const witnessPublic = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(vector.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });
const origin = vector.log.origin;
const notes = vector.exchanges.map(item => {
  const bytes = Buffer.from(item.monitorNoteUtf8Hex, 'hex');
  assert.equal(sha(bytes), item.monitorNoteSha256);
  return bytes.toString('utf8');
});
const latest = notes.at(-1);
const witness = { name: vector.witness.name, publicKey: witnessPublic, at: vector.exchanges.at(-1).at };
const logKeys = [{ name: origin, publicKey: logPublic }];

test('monitor checkpoints keep the verified log signature and the witness cosignature only', () => {
  assert.equal(monitorPath(origin), `${vector.log.originSha256}/checkpoint`);
  assert.equal(sha(Buffer.from(origin)), vector.log.originSha256);
  for (const [index, note] of notes.entries()) {
    const exchange = vector.exchanges[index];
    const checkpoint = parseCheckpointEnvelope(note);
    assert.equal(checkpoint.origin, origin);
    assert.equal(checkpoint.size, BigInt(exchange.size));
    assert.equal(checkpoint.root.toString('hex'), vector.roots[exchange.size]);
    assert.deepEqual(checkpoint.signatures.map(item => item.name), [origin, vector.witness.name]);
    const [logLine, own] = checkpoint.signatures;
    assert.equal(logLine.keyID.toString('hex'), vector.log.keyIDHex);
    assert.equal(verify(null, Buffer.from(checkpoint.body), logPublic, logLine.signature), true);
    assert.deepEqual(own.keyID, mlDsa87KeyID(vector.witness.name, witnessPublic));
    assert.equal(own.signature.readBigUInt64BE(0), BigInt(exchange.at));
    const context = { name: vector.witness.name, origin, start: 0n, end: checkpoint.size, root: checkpoint.root,
      timestamp: BigInt(exchange.at) };
    assert.equal(verifyCosignature(context, own.signature.subarray(8), witnessPublic), true);
  }
});

for (const item of vector.cases) {
  test(`monitor path: ${item.id}`, () => {
    const result = processMonitorCheckpoint(item.path, value => (value === vector.log.originSha256 ? latest : null));
    assert.equal(result.status, item.status);
    assert.equal(result.body, item.status === 200 ? latest : '');
  });
}

async function serve(body, run, status = 200) {
  const server = createServer((req, res) => {
    const result = req.url.startsWith('/monitor/')
      ? processMonitorCheckpoint(req.url.slice('/monitor/'.length), value => (value === vector.log.originSha256 ? body : null))
      : { status: 404, body: '' };
    res.writeHead(status === 200 ? result.status : status);
    res.end(status === 200 ? result.body : '');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return await run(`http://127.0.0.1:${server.address().port}/monitor`); }
  finally { await new Promise(resolve => server.close(resolve)); }
}

test('monitor client verifies the latest checkpoint and reports a never-cosigned log', async () => {
  await serve(latest, async prefix => {
    const result = await getMonitorCheckpoint(prefix, origin, witness, logKeys);
    assert.equal(result.status, 200);
    assert.equal(result.size, BigInt(vector.exchanges.at(-1).size));
    assert.equal(result.timestamp, BigInt(vector.exchanges.at(-1).at));
    assert.deepEqual(await getMonitorCheckpoint(prefix, 'other.example/log', witness, logKeys), { status: 404 });
  });
});

test('monitor client applies the caller maxAge to the witness timestamp', async () => {
  assert.equal(vector.maxAgeCases.length, 3);
  await serve(latest, async prefix => {
    for (const item of vector.maxAgeCases) {
      const options = { ...witness, at: item.at, ...(item.maxAge === null ? {} : { maxAge: item.maxAge }) };
      if (item.expected === 'VALID') assert.equal((await getMonitorCheckpoint(prefix, origin, options, logKeys)).status, 200, item.id);
      else await assert.rejects(getMonitorCheckpoint(prefix, origin, options, logKeys), { code: item.expected }, item.id);
    }
    for (const maxAge of [-1, 1.5, '3600']) {
      await assert.rejects(getMonitorCheckpoint(prefix, origin, { ...witness, maxAge }, logKeys), { code: 'MONITOR_TIME' });
    }
  });
});

test('monitor client rejects tampered, incomplete and mismatched checkpoints', async () => {
  const lines = latest.split('\n');
  const witnessLine = lines.findIndex(line => line.startsWith(`— ${vector.witness.name} `));
  const tampered = [...lines];
  const payload = Buffer.from(tampered[witnessLine].split(' ').at(-1), 'base64');
  payload[payload.length - 1] ^= 1;
  tampered[witnessLine] = `— ${vector.witness.name} ${payload.toString('base64')}`;
  const cases = [
    ['MONITOR_WITNESS_SIGNATURE', tampered.join('\n')],
    ['MONITOR_WITNESS_SIGNATURE', lines.filter((_, index) => index !== witnessLine).join('\n')],
    ['MONITOR_LOG_SIGNATURE', lines.filter(line => !line.startsWith(`— ${origin} `)).join('\n')],
    ['MONITOR_ORIGIN', notes[0].replace(origin, 'log.example/other')],
  ];
  for (const [code, body] of cases) {
    await serve(body, async prefix => {
      await assert.rejects(getMonitorCheckpoint(prefix, origin, witness, logKeys), { code });
    });
  }
  await serve(latest, async prefix => {
    await assert.rejects(getMonitorCheckpoint(prefix, origin, { ...witness, at: vector.exchanges.at(-1).at - 31 }, logKeys),
      { code: 'MONITOR_WITNESS_TIME' });
  });
  await serve(latest, async prefix => {
    await assert.rejects(getMonitorCheckpoint(prefix, origin, witness, logKeys), error => error.code === 'MONITOR_HTTP_STATUS' && error.status === 503);
  }, 503);
});
