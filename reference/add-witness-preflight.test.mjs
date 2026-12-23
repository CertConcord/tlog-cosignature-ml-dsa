import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, createSecretKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-witness-preflight.json', import.meta.url)));
const source = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const mixed = readFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url));
const live = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const policy = readFileSync(new URL('../vectors/add-log-key-policy.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(source), vector.source.sha256);
assert.equal(sha(mixed), vector.mixedSource.sha256);
assert.equal(sha(live), vector.liveSource.sha256);
assert.equal(sha(policy), vector.policySource.sha256);
const request = Buffer.from(vector.requestUtf8Hex, 'hex');
const response = Buffer.from(vector.responseUtf8Hex, 'hex');
const message = Buffer.from(vector.signingInputHex, 'hex');
for (const [value, length, digest] of [[request, vector.requestBytes, vector.requestSha256],
  [response, vector.responseBytes, vector.responseSha256],
  [message, vector.signingInputBytes, vector.signingInputSha256]]) {
  assert.equal(value.length, length);
  assert.equal(sha(value), digest);
}
const payload = Buffer.from(/^— [^ ]+ ([A-Za-z0-9+/=]+)\n$/u.exec(response.toString('utf8'))[1], 'base64');
const signature = payload.subarray(12);
assert.equal(signature.length, 4627);
const key = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const privateKey = createPrivateKey({ key: Buffer.from(JSON.parse(live).witness.pkcs8Hex, 'hex'),
  format: 'der', type: 'pkcs8' });
const nonstandardPublic = key(vector.keys.validSpkiHex);
Object.setPrototypeOf(nonstandardPublic, Object.create(Object.getPrototypeOf(nonstandardPublic)));
const keys = { valid: key(vector.keys.validSpkiHex), private: privateKey,
  ed25519: key(vector.keys.ed25519SpkiHex), 'ml-dsa-44': key(vector.keys.mlDsa44SpkiHex),
  'der-bytes': Buffer.from(vector.keys.validSpkiHex, 'hex'), missing: undefined,
  symmetric: createSecretKey(Buffer.alloc(32, 0x42)), 'nonstandard-public': nonstandardPublic };
assert.equal(keys.valid.asymmetricKeyType, 'ml-dsa-87');
assert.equal(keys.ed25519.asymmetricKeyType, 'ed25519');
assert.equal(keys['ml-dsa-44'].asymmetricKeyType, 'ml-dsa-44');
assert.deepEqual(createPublicKey(privateKey).export({ format: 'der', type: 'spki' }),
  Buffer.from(vector.keys.validSpkiHex, 'hex'));
const logKey = key(vector.logSpkiHex);
const monitorNote = Buffer.from(vector.monitorNoteUtf8Hex, 'hex');
assert.equal(monitorNote.length, vector.monitorNoteBytes);
assert.equal(sha(monitorNote), vector.monitorNoteSha256);
assert.equal(monitorNote.toString('hex'), JSON.parse(policy).monitorNoteUtf8Hex);

for (const item of vector.cases) {
  test(`add-checkpoint witness key preflight: ${item.id}`, () => {
    let signerCalls = 0;
    const input = item.entry === 'raw' ? request : request.toString('utf8');
    const entry = item.entry === 'raw' ? processAddCheckpointBytes : processAddCheckpoint;
    const settings = { name: vector.witnessName, publicKey: keys[item.key], at: vector.at,
      logKeys: origin => origin === vector.origin ? [{ name: vector.origin, publicKey: logKey }] : null,
      latest: () => ({ size: 0n, timestamp: 0n }),
      sign(bytes) {
        signerCalls++;
        assert.deepEqual(Buffer.from(bytes), message);
        return signature;
      } };
    if (item.expected === 'VALID') {
      const result = entry(input, settings);
      assert.equal(result.status, 200);
      assert.deepEqual(Buffer.from(result.body), response);
      assert.deepEqual(Buffer.from(result.record.monitorNote), monitorNote);
    } else {
      assert.throws(() => entry(input, settings), { code: item.expected });
    }
    assert.equal(signerCalls, item.signerCalls);
  });
}
