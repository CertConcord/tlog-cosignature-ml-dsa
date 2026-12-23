import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { parseAddCheckpointRequest, processAddCheckpoint } from './add-checkpoint.mjs';
import { emptyTreeHash, verifyConsistency } from './consistency.mjs';
import { mlDsa87KeyID, verifyCosignature } from './extension.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(sourceBytes), vector.sources.sourceLiveVectorSha256);
const source = JSON.parse(sourceBytes);
const witnessPrivate = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(vector.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });
const origin = vector.log.origin;
const root = n => Buffer.from(vector.roots[n], 'hex');
const wire = item => {
  const bytes = Buffer.from(item.wireUtf8Hex, 'hex');
  assert.equal(bytes.length, item.wireBytes);
  assert.equal(sha(bytes), item.wireSha256);
  return bytes.toString('utf8');
};
const settingsFor = (stateSize, calls = { sign: 0 }) => ({
  name: vector.witness.name, publicKey: witnessPublic, at: vector.witness.at,
  logKeys: value => (value === origin ? [{ name: origin, publicKey: logPublic }] : null),
  latest: () => (stateSize === 0 ? { size: 0n, timestamp: 0n }
    : { size: BigInt(stateSize), root: root(stateSize), timestamp: 1n }),
  sign(message) { calls.sign++; return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
});
const cosignatureContext = size => ({ name: vector.witness.name, origin, start: 0n, end: BigInt(size), root: root(size),
  timestamp: BigInt(vector.witness.at) });
function checkResponseLine(body, size) {
  assert.match(body, /^— \S+ [A-Za-z0-9+/=]+\n$/u);
  const [, name, payloadText] = /^— (\S+) (\S+)\n$/u.exec(body);
  assert.equal(name, vector.witness.name);
  const payload = Buffer.from(payloadText, 'base64');
  assert.deepEqual(payload.subarray(0, 4), mlDsa87KeyID(vector.witness.name, witnessPublic));
  assert.equal(payload.readBigUInt64BE(4), BigInt(vector.witness.at));
  assert.equal(verifyCosignature(cosignatureContext(size), payload.subarray(12), witnessPublic), true);
}

test('frozen roots, log key ID and empty-tree hash', () => {
  const leaf = i => createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(vector.leafPrefixAscii + i, 'ascii')])).digest();
  assert.equal(root(0).toString('hex'), emptyTreeHash.toString('hex'));
  assert.equal(vector.leafCount, 20);
  const raw = logPublic.export({ format: 'der', type: 'spki' }).subarray(-32);
  assert.equal(sha(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]), raw])).slice(0, 8), vector.log.keyIDHex);
  assert.equal(leaf(0).length, 32);
});

for (const item of vector.cases) {
  test(`add-checkpoint: ${item.id}`, () => {
    const text = wire(item);
    const calls = { sign: 0 };
    const result = processAddCheckpoint(text, settingsFor(item.stateSize, calls));
    assert.equal(result.status, item.status);
    const frozen = Buffer.from(item.responseUtf8Hex, 'hex').toString('utf8');
    if (item.status === 200) {
      const size = Number(parseAddCheckpointRequest(text).checkpoint.size);
      checkResponseLine(result.body, size);
      checkResponseLine(frozen, size);
      assert.equal(result.record.origin, origin);
      assert.equal(result.record.size, BigInt(size));
      assert.equal(result.record.previousSize, BigInt(item.stateSize));
      const parsed = parseAddCheckpointRequest(text).checkpoint;
      assert.equal(result.record.monitorNote.startsWith(parsed.body + '\n'), true);
      assert.equal(result.record.monitorNote.endsWith(result.body), true);
      assert.equal(parseCheckpointEnvelope(result.record.monitorNote).signatures.length, 2);
      assert.deepEqual(result.record.root, root(size));
      assert.equal(calls.sign, 1);
    } else {
      assert.equal(result.body, frozen);
      assert.equal(result.record, undefined);
      assert.equal(calls.sign, 0);
      if (item.status === 409) {
        assert.equal(result.contentType, 'text/x.tlog.size');
        assert.equal(result.body, `${item.stateSize}\n`);
      } else {
        assert.equal(result.body, '');
      }
    }
  });
}

test('frozen consistency proofs bind the old and new roots', () => {
  for (const item of vector.cases.filter(value => value.status === 200 && value.stateSize > 0)) {
    const request = parseAddCheckpointRequest(wire(item));
    const size = request.checkpoint.size;
    assert.equal(verifyConsistency(request.oldSize, size, root(item.stateSize), root(Number(size)), request.proof), true);
    if (request.proof.length > 0) {
      assert.equal(verifyConsistency(request.oldSize, size, root(item.stateSize), Buffer.alloc(32), request.proof), false);
      assert.equal(verifyConsistency(request.oldSize, size, Buffer.alloc(32), root(Number(size)), request.proof), false);
    }
  }
});

test('policy and caller errors stay separate from client statuses', () => {
  const text = wire(vector.cases[0]);
  assert.throws(() => processAddCheckpoint(text, { ...settingsFor(0), sign: undefined }), { code: 'ADD_CHECKPOINT_POLICY' });
  // A checkpoint cosignature carries the current time; zero is reserved for arbitrary subtrees.
  assert.throws(() => processAddCheckpoint(text, { ...settingsFor(0), at: 0 }), { code: 'ADD_CHECKPOINT_POLICY' });
  assert.throws(() => processAddCheckpoint(text, { ...settingsFor(0), latest: () => ({ size: 7 }) }), { code: 'ADD_CHECKPOINT_POLICY' });
  assert.throws(() => processAddCheckpoint(text, { ...settingsFor(0), sign: () => Buffer.alloc(4627) }),
    { code: 'ADD_CHECKPOINT_SIGNER_SIGNATURE' });
});

test('real HTTP loopback witness advances its recorded state', async () => {
  let state = { size: 0n, timestamp: 0n };
  const settings = { ...settingsFor(0), latest: () => state };
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const result = processAddCheckpoint(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)), settings);
    if (result.status === 200) state = result.record;
    res.writeHead(result.status, result.contentType ? { 'content-type': result.contentType } : {});
    res.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = body => new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port: server.address().port, path: '/add-checkpoint', method: 'POST' }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, type: res.headers['content-type'], body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(body);
  });
  const byId = Object.fromEntries(vector.cases.map(item => [item.id, wire(item)]));
  try {
    let response = await post(byId['add-first-cosign-0-to-7']);
    assert.equal(response.status, 200);
    checkResponseLine(response.body, 7);
    response = await post(byId['add-stale-old-size']);
    assert.deepEqual([response.status, response.type, response.body], [409, 'text/x.tlog.size', '7\n']);
    response = await post(byId['add-extend-7-to-13']);
    assert.equal(response.status, 200);
    checkResponseLine(response.body, 13);
    response = await post(byId['add-bad-proof-byte']);
    assert.equal(response.status, 422);
    response = await post(byId['add-extend-13-to-20']);
    assert.equal(response.status, 200);
    checkResponseLine(response.body, 20);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
  assert.equal(state.size, 20n);
});
