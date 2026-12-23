// Freeze zero-tree checkpoint requests and their witness response under fixed test keys.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';

const liveBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const live = JSON.parse(liveBytes);
const add = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const origin = add.log.origin;
const logPrivate = createPrivateKey({ key: Buffer.from('302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'), format: 'der', type: 'pkcs8' });
const logPublic = createPublicKey(logPrivate);
const witnessPrivate = createPrivateKey({ key: Buffer.from(live.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
assert.equal(witnessPublic.export({ format: 'der', type: 'spki' }).toString('hex'), add.witness.spkiHex);
const logID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]),
  logPublic.export({ format: 'der', type: 'spki' }).subarray(-32)])).digest().subarray(0, 4);
const canonicalRoot = createHash('sha256').digest();
const wrongRoot = Buffer.alloc(32);

function requestFor(root) {
  const body = `${origin}\n0\n${root.toString('base64')}\n`;
  const signature = sign(null, Buffer.from(body), logPrivate);
  const note = `${body}\n— ${origin} ${Buffer.concat([logID, signature]).toString('base64')}\n`;
  return Buffer.from(`old 0\n\n${note}`);
}

const valid = requestFor(canonicalRoot), wrong = requestFor(wrongRoot);
let signedInput;
const settings = { name: add.witness.name, publicKey: witnessPublic, at: add.witness.at,
  logKeys: value => value === origin ? [{ name: origin, publicKey: logPublic }] : null,
  latest: () => ({ size: 0n, timestamp: 0n }),
  sign(message) { signedInput = Buffer.from(message); return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
};
const accepted = processAddCheckpoint(valid.toString('utf8'), settings);
assert.equal(accepted.status, 200);
assert.equal(processAddCheckpoint(wrong.toString('utf8'), settings).status, 422);
const vector = {
  schemaVersion: 1, wireProfile: add.wireProfile, sourceLiveVectorSha256: sha(liveBytes),
  origin, witness: add.witness,
  log: { spkiHex: logPublic.export({ format: 'der', type: 'spki' }).toString('hex'), keyIDHex: logID.toString('hex') },
  roots: { canonicalHex: canonicalRoot.toString('hex'), wrongHex: wrongRoot.toString('hex') },
  wires: { canonical: encoded(valid), wrong: encoded(wrong) },
  signedInput: { bytes: signedInput.length, sha256: sha(signedInput) },
  responses: { success: encoded(Buffer.from(accepted.body)), empty: encoded(Buffer.alloc(0)) },
  cases: [
    { id: 'add-zero-root-canonical', wire: 'canonical', expected: 'HTTP_200', signerCalls: 1, response: 'success' },
    { id: 'add-zero-root-wrong', wire: 'wrong', expected: 'HTTP_422', signerCalls: 0, response: 'empty' },
  ],
};
writeFileSync(new URL('../vectors/add-zero-root-storage.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
