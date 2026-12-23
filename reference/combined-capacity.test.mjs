import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpointBytes, processMonitorCheckpoint, monitorPath } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { maxMonitorCheckpointBytes, parseCheckpointEnvelope, parseMonitorCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/combined-capacity.json', import.meta.url)));
const source = JSON.parse(readFileSync(new URL('../vectors/monitor-65-signatures.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const match = (bytes, item) => {
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
};
const logKeys = source.logSpkiHex.map(hex => ({ name: vector.origin,
  publicKey: createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' }) }));
const witness = { name: vector.witnessName,
  publicKey: createPublicKey({ key: Buffer.from(vector.witnessSpkiHex, 'hex'), format: 'der', type: 'spki' }),
  at: vector.at };
const response = Buffer.from(vector.response.utf8Hex, 'hex');
const payload = Buffer.from(/^— \S+ (\S+)\n$/u.exec(response.toString())[1], 'base64');
function signedSettings() {
  let calls = 0;
  return { settings: { ...witness, logKeys: () => logKeys, latest: () => ({ size: 0n, timestamp: 0n }),
    sign() { calls++; return payload.subarray(12); } }, calls: () => calls };
}

function reconstructed() {
  const body = vector.baseBodyAscii + vector.extensionAscii.repeat(vector.extensionBytes) + '\n';
  const lines = vector.logSignatureHex.map((hex, index) => {
    const publicRaw = Buffer.from(source.logSpkiHex[index], 'hex').subarray(-32);
    const id = createHash('sha256').update(Buffer.concat([Buffer.from(vector.origin + '\n'),
      Buffer.from([1]), publicRaw])).digest().subarray(0, 4);
    return `— ${vector.origin} ${Buffer.concat([id, Buffer.from(hex, 'hex')]).toString('base64')}\n`;
  });
  assert.equal(new Set(lines).size, 64);
  const request = Buffer.from(vector.prefixAscii + body + '\n' + lines.join(''));
  const note = Buffer.from(body + '\n' + lines.join('') + response.toString());
  const tooLargePost = Buffer.from(vector.prefixAscii + vector.baseBodyAscii +
    vector.extensionAscii.repeat(vector.extensionBytes + 1) + '\n\n' + lines.join(''));
  const at = vector.tooLargeMonitor.insertionOffset;
  assert.equal(note[at], 0x0a);
  const tooLargeNote = Buffer.concat([note.subarray(0, at), Buffer.from(vector.tooLargeMonitor.insertionAscii), note.subarray(at)]);
  return { request, note, tooLargePost, tooLargeNote };
}

test('64 verified log lines, an opaque extension and one witness fit both exact limits', () => {
  const { settings, calls } = signedSettings();
  const { request, note, tooLargePost, tooLargeNote } = reconstructed();
  match(request, vector.request);
  match(response, vector.response);
  match(note, vector.monitor);
  match(tooLargePost, vector.tooLargePost);
  match(tooLargeNote, vector.tooLargeMonitor);
  assert.equal(request.length, 1048576);
  assert.equal(note.length, maxMonitorCheckpointBytes);
  assert.equal(parseMonitorCheckpointEnvelope(note.toString()).signatures.length, 65);
  assert.throws(() => parseCheckpointEnvelope(note.toString()), { code: 'CHECKPOINT_ENCODING' });
  const signed = processAddCheckpointBytes(request, settings);
  assert.equal(signed.status, 200);
  match(Buffer.from(signed.body), vector.response);
  match(Buffer.from(signed.record.monitorNote), vector.monitor);
  assert.equal(calls(), 1);
  assert.equal(processMonitorCheckpoint(monitorPath(vector.origin), () => signed.record.monitorNote).status, 200);
  assert.equal(processAddCheckpointBytes(tooLargePost, settings).status, 400);
  assert.equal(calls(), 1);
  assert.equal(tooLargeNote.at(-1), 0x0a);
  assert.throws(() => processMonitorCheckpoint(monitorPath(vector.origin), () => tooLargeNote.toString()), { code: 'MONITOR_POLICY' });
  assert.throws(() => parseMonitorCheckpointEnvelope(tooLargeNote.toString()), { code: 'CHECKPOINT_ENCODING' });
});

test('real POST and GET preserve the complete 64-log maximum note and reject an extra byte', async () => {
  const { settings, calls } = signedSettings();
  const { request, note, tooLargeNote } = reconstructed();
  const route = monitorPath(vector.origin);
  const received = [];
  let stored = null;
  const server = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/add-checkpoint') {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bytes = Buffer.concat(chunks);
      received.push({ bytes: bytes.length, sha256: sha(bytes) });
      const result = processAddCheckpointBytes(bytes, settings);
      if (result.status === 200) stored = result.record.monitorNote;
      res.writeHead(result.status); res.end(result.body); return;
    }
    if (req.url === `/monitor/${route}`) {
      const result = processMonitorCheckpoint(route, () => stored);
      res.writeHead(result.status); res.end(result.body); return;
    }
    if (req.url === `/oversized/${route}`) {
      res.writeHead(200); res.end(tooLargeNote); return;
    }
    res.writeHead(404); res.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const host = `http://127.0.0.1:${server.address().port}`;
    const post = await postAddCheckpoint(host, request.toString(), witness);
    assert.equal(post.status, 200);
    match(Buffer.from(post.line), vector.response);
    assert.deepEqual(received, [{ bytes: vector.request.bytes, sha256: vector.request.sha256 }]);
    match(Buffer.from(stored), vector.monitor);
    const get = await getMonitorCheckpoint(host + '/monitor', vector.origin, witness, logKeys);
    assert.equal(get.status, 200);
    match(Buffer.from(get.note), vector.monitor);
    assert.equal(get.size, 7n);
    await assert.rejects(getMonitorCheckpoint(host + '/oversized', vector.origin, witness, logKeys),
      { code: 'MONITOR_RESPONSE', cause: 'MONITOR_HTTP_BODY_LIMIT' });
  } finally { await new Promise(resolve => server.close(resolve)); }
  assert.equal(calls(), 1);
});
