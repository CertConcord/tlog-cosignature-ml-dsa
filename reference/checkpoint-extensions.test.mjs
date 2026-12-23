import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpointBytes, processMonitorCheckpoint, monitorPath } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { processSignSubtree } from './http.mjs';
import { parseCheckpointEnvelope, parseMonitorCheckpointEnvelope, maxMonitorCheckpointBytes } from './transport.mjs';
import { subtreeInput } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/checkpoint-extensions.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = item => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return bytes;
};
const witnessPublic = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const root = Buffer.from(vector.rootHex, 'hex');
const origin = vector.log.origin;
const logKeys = [{ name: origin, publicKey: logPublic }];
assert.deepEqual(vector.boundaryCases.map(item => item.expected), ['HTTP_200', 'VALID', 'HTTP_400', 'MONITOR_RESPONSE']);
function signedSettings(item, name = vector.witness.name) {
  let calls = 0;
  const signature = item.response && Buffer.from(raw(item.response).toString().split(' ')[2], 'base64').subarray(12);
  const settings = { name, publicKey: witnessPublic, at: vector.witness.at,
    logKeys: value => value === origin ? logKeys : null, latest: () => ({ size: 0n, timestamp: 0n }),
    sign(message) { calls++; assert.equal(sha(message), item.signingInput.sha256); return signature; } };
  return { settings, calls: () => calls };
}

test('the generic checkpoint retains its one MiB limit and admits opaque nonempty extensions', () => {
  for (const item of vector.cases.filter(value => value.expected === 'HTTP_200')) {
    const request = raw(item.request).toString();
    const note = request.slice('old 0\n\n'.length);
    const parsed = parseCheckpointEnvelope(note);
    assert.equal(parsed.body, `${origin}\n1\n${root.toString('base64')}\n${item.extensions.map(line => line + '\n').join('')}`);
    assert.equal(parsed.signatures.length, 1);
  }
  const original = raw(vector.cases[1].request);
  const malformed = [original.toString().replace('opaque: v1\n', '\n'),
    original.toString().replace('opaque: v1', 'opaque:\tv1'),
    original.toString().replace('opaque: v1', 'opaque:\0v1')];
  for (const text of malformed) {
    const { settings, calls } = signedSettings(vector.cases[0]);
    assert.equal(processAddCheckpointBytes(Buffer.from(text), settings).status, 400);
    assert.equal(calls(), 0);
  }
  const invalidUtf8 = Buffer.from(original);
  invalidUtf8[invalidUtf8.indexOf('opaque:') + 8] = 0xff;
  const { settings, calls } = signedSettings(vector.cases[0]);
  assert.equal(processAddCheckpointBytes(invalidUtf8, settings).status, 400);
  assert.equal(calls(), 0);
  assert.throws(() => parseCheckpointEnvelope('x'.repeat(1048577)), { code: 'CHECKPOINT_ENCODING' });
});

test('full signed-note bytes bind extensions; subtree gates refuse extension lines the cosignature does not cover', () => {
  assert.equal(vector.cases[0].signingInput.sha256, vector.cases[1].signingInput.sha256);
  assert.equal(vector.cases[1].signingInput.sha256, vector.cases[2].signingInput.sha256);
  for (const item of vector.cases) {
    const { settings, calls } = signedSettings(item);
    const result = processAddCheckpointBytes(raw(item.request), settings);
    assert.equal(`HTTP_${result.status}`, item.expected);
    assert.equal(calls(), item.signCalls);
    if (result.status === 200) {
      assert.deepEqual(Buffer.from(result.body), raw(item.response));
      assert.deepEqual(Buffer.from(result.record.monitorNote), raw(item.monitor));
      assert.equal(parseMonitorCheckpointEnvelope(result.record.monitorNote).signatures.length, 2);
    } else assert.equal(result.body, '');
  }
  for (const item of vector.subtree.cases) {
    const wire = raw(item.request).toString();
    let calls = 0;
    const response = processSignSubtree(wire, { name: vector.witness.name, publicKey: witnessPublic,
      at: vector.witness.at, originKnown: value => value === origin,
      sign() { calls++; return Buffer.from(vector.subtree.signatureHex, 'hex'); } });
    // The stored response and signing input remain valid bytes; the gate now refuses before signing.
    assert.deepEqual(response, { status: 400, body: '' });
    assert.equal(calls, 0);
  }
  assert.equal(vector.subtree.cases[0].request.sha256 === vector.subtree.cases[1].request.sha256, false);
});

function largeRequest() {
  const spec = vector.large;
  const body = spec.baseBodyAscii + spec.extensionAscii.repeat(spec.extensionBytes) + '\n';
  const line = `— ${origin} ${Buffer.concat([Buffer.from(vector.log.keyIDHex, 'hex'), Buffer.from(spec.logSignatureHex, 'hex')]).toString('base64')}\n`;
  const bytes = Buffer.from(spec.prefixAscii + body + '\n' + line);
  assert.equal(bytes.length, spec.request.bytes);
  assert.equal(sha(bytes), spec.request.sha256);
  return bytes;
}

function overLimitMonitor(note) {
  const offset = vector.large.baseBodyAscii.length + vector.large.extensionBytes;
  assert.equal(note[offset], '\n');
  const oversized = note.slice(0, offset) + 'x' + note.slice(offset);
  assert.equal(oversized.endsWith('\n'), true);
  assert.equal(Buffer.byteLength(oversized), vector.large.overLimit.bytes);
  assert.equal(sha(Buffer.from(oversized)), vector.large.overLimit.sha256);
  return oversized;
}

test('one MiB POST yields the exact maximum monitor note and preserves old request limits', () => {
  const spec = vector.large;
  const { settings, calls } = signedSettings(spec, spec.witnessName);
  const result = processAddCheckpointBytes(largeRequest(), settings);
  assert.equal(result.status, 200);
  assert.equal(calls(), 1);
  assert.deepEqual(Buffer.from(result.body), raw(spec.response));
  const note = Buffer.from(result.record.monitorNote);
  assert.equal(note.length, maxMonitorCheckpointBytes);
  assert.equal(note.length, vector.bounds.postBytes - vector.bounds.minimalPostPrefixBytes + vector.bounds.witnessLineBytes);
  assert.equal(sha(note), spec.monitor.sha256);
  assert.equal(processMonitorCheckpoint(monitorPath(origin), () => result.record.monitorNote).body, result.record.monitorNote);
  const oversized = overLimitMonitor(result.record.monitorNote);
  assert.throws(() => processMonitorCheckpoint(monitorPath(origin), () => oversized), { code: 'MONITOR_POLICY' });
  assert.throws(() => parseMonitorCheckpointEnvelope(oversized), { code: 'CHECKPOINT_ENCODING' });
  assert.throws(() => parseCheckpointEnvelope(result.record.monitorNote), { code: 'CHECKPOINT_ENCODING' });
  assert.equal(processAddCheckpointBytes(Buffer.concat([largeRequest(), Buffer.from('x')]), settings).status, 400);
});

test('actual POST and GET carry the complete maximum note; oversized GET is rejected before decoding', async () => {
  const spec = vector.large;
  const { settings } = signedSettings(spec, spec.witnessName);
  let stored;
  const posts = [];
  const route = monitorPath(origin);
  const server = createServer(async (req, res) => {
    if (req.method === 'POST') {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bytes = Buffer.concat(chunks);
      posts.push({ path: req.url, bytes: bytes.length, sha256: sha(bytes) });
      const reply = processAddCheckpointBytes(bytes, settings);
      if (reply.status === 200) stored = reply.record.monitorNote;
      res.writeHead(reply.status); res.end(reply.body); return;
    }
    if (req.url === `/monitor/${route}`) {
      const reply = processMonitorCheckpoint(route, () => stored);
      res.writeHead(reply.status); res.end(reply.body); return;
    }
    if (req.url === `/oversized/${route}`) {
      res.writeHead(200); res.end(stored + 'x'); return;
    }
    res.writeHead(404); res.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const post = await fetch(base + '/add-checkpoint', { method: 'POST', body: largeRequest() });
    assert.equal(post.status, 200);
    assert.deepEqual(Buffer.from(await post.text()), raw(spec.response));
    const witnessed = await postAddCheckpoint(base, largeRequest().toString(),
      { name: spec.witnessName, publicKey: witnessPublic, at: vector.witness.at });
    assert.equal(witnessed.status, 200);
    assert.deepEqual(Buffer.from(witnessed.line), raw(spec.response));
    assert.deepEqual(posts, [0, 1].map(() => ({ path: '/add-checkpoint', bytes: spec.request.bytes,
      sha256: spec.request.sha256 })));
    assert.equal(sha(Buffer.from(stored)), spec.monitor.sha256);
    const witness = { name: spec.witnessName, publicKey: witnessPublic, at: vector.witness.at };
    const result = await getMonitorCheckpoint(base + '/monitor', origin, witness, logKeys);
    assert.equal(result.status, 200);
    assert.equal(sha(Buffer.from(result.note)), spec.monitor.sha256);
    await assert.rejects(getMonitorCheckpoint(base + '/oversized', origin, witness, logKeys),
      { code: 'MONITOR_RESPONSE', cause: 'MONITOR_HTTP_BODY_LIMIT' });
  } finally { await new Promise(resolve => server.close(resolve)); }
});
