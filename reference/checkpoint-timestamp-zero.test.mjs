import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { processSignSubtree } from './http.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/checkpoint-timestamp-zero.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(sourceBytes), vector.sources.sourceLiveVectorSha256);
const source = JSON.parse(sourceBytes);
const privateKey = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const { name, at } = vector.witness;
const { origin } = vector;
const size = BigInt(vector.size);
const root = Buffer.from(vector.rootHex, 'hex');
const hint = mlDsa87KeyID(name, publicKey);
const witness = { name, publicKey, at };

function material(item, timestamp) {
  const signature = Buffer.from(item.signatureHex, 'hex');
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(timestamp);
  const line = `— ${name} ${Buffer.concat([hint, stamp, signature]).toString('base64')}\n`;
  const note = `${origin}\n${size}\n${root.toString('base64')}\n\n${line}`;
  assert.equal(sha(Buffer.from(note)), item.noteSha256);
  return { signature, line, note, request: `subtree 0 ${size}\n${root.toString('base64')}\n\n${note}` };
}
const zero = material(vector.zero, 0n);
const fresh = material(vector.fresh, BigInt(at));

test('the zero-timestamp checkpoint cosignature is byte-identical to a [0, size) subtree cosignature', () => {
  const leaf = i => createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(vector.leafPrefixAscii + i, 'ascii')])).digest();
  assert.equal(leaf(0).length, 32);
  const checkpointInput = subtreeInput({ name, origin, start: 0n, end: size, root, timestamp: 0n });
  assert.equal(checkpointInput.toString('hex'), vector.zero.signedInputHex);
  assert.equal(vector.zero.signedInputHex, vector.subtreeInputHex);
  assert.equal(verifyCosignature({ name, origin, start: 0n, end: size, root, timestamp: 0n }, zero.signature, publicKey), true);
  // The same signature authenticates as the subtree cosignature response for [0, size).
  verifySubtreeResponse(fresh.request, zero.signature.toString('base64') + '\n', witness);
  assert.notEqual(vector.fresh.signedInputHex, vector.subtreeInputHex);
});

test('verifySubtreeCheckpoint and verifySubtreeRequest reject the zero timestamp before verification', () => {
  assert.throws(() => verifySubtreeCheckpoint(zero.note, witness), { code: 'CHECKPOINT_TIMESTAMP_ZERO' });
  assert.throws(() => verifySubtreeRequest(zero.request, witness), { code: 'CHECKPOINT_TIMESTAMP_ZERO' });
  assert.equal(verifySubtreeCheckpoint(fresh.note, witness).origin, origin);
  assert.equal(verifySubtreeRequest(fresh.request, witness).origin, origin);
});

test('the stateless sign-subtree adapter answers 403 for a zero-timestamp checkpoint', () => {
  let signerCalls = 0;
  const settings = { ...witness, originKnown: value => value === origin,
    sign(message) { signerCalls++; return sign(null, message, { key: privateKey, context: Buffer.alloc(0) }); } };
  assert.equal(processSignSubtree(zero.request, settings).status, 403);
  assert.equal(signerCalls, 0);
  assert.equal(processSignSubtree(fresh.request, settings).status, 200);
});

test('postAddCheckpoint rejects a zero-timestamp witness cosignature and accepts a fresh one', async () => {
  const add = `old 0\n\n${origin}\n${size}\n${root.toString('base64')}\n\n— ${origin} ${Buffer.alloc(68).toString('base64')}\n`;
  for (const [body, expected] of [[zero.line, 'CHECKPOINT_TIMESTAMP_ZERO'], [fresh.line, 'VALID']]) {
    const server = createServer((req, res) => { req.resume(); req.on('end', () => { res.writeHead(200); res.end(body); }); });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const prefix = `http://127.0.0.1:${server.address().port}`;
      if (expected === 'VALID') assert.equal((await postAddCheckpoint(prefix, add, witness)).timestamp, BigInt(at));
      else await assert.rejects(postAddCheckpoint(prefix, add, witness), { code: expected });
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  }
});
