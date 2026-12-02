import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { subtreeInput } from '../reference/extension.mjs';
import { parseAddCheckpointRequest } from '../reference/add-checkpoint.mjs';

const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const mixedBytes = readFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url));
const liveBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const policyBytes = readFileSync(new URL('../vectors/add-log-key-policy.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const mixed = JSON.parse(mixedBytes);
const policy = JSON.parse(policyBytes);
const first = source.cases.find(item => item.id === 'add-first-cosign-0-to-7');
assert(first && first.status === 200 && first.stateSize === 0);
const sha = value => createHash('sha256').update(value).digest('hex');
const request = Buffer.from(first.wireUtf8Hex, 'hex');
const response = Buffer.from(first.responseUtf8Hex, 'hex');
const monitorNote = Buffer.concat([request.subarray(7), response]);
assert.equal(request.length, 206);
assert.equal(response.length, 6218);
assert.equal(monitorNote.length, 6417);
assert.equal(monitorNote.toString('hex'), policy.monitorNoteUtf8Hex);
const parsed = parseAddCheckpointRequest(request.toString('utf8'));
const message = subtreeInput({ name: source.witness.name, origin: parsed.checkpoint.origin,
  start: 0n, end: parsed.checkpoint.size, root: parsed.checkpoint.root,
  timestamp: BigInt(source.witness.at) });
const cases = [];
for (const entry of ['text', 'raw']) {
  for (const [key, expected, signerCalls] of [
    ['valid', 'VALID', 1],
    ['private', 'VALID', 1],
    ['missing', 'NOTE_KEY_SCHEME', 0],
    ['ed25519', 'NOTE_KEY_SCHEME', 0],
    ['ml-dsa-44', 'NOTE_KEY_SCHEME', 0],
    ['der-bytes', 'NOTE_KEY_SCHEME', 0],
    ['symmetric', 'NOTE_KEY_SCHEME', 0],
    ['nonstandard-public', 'NOTE_KEY_SCHEME', 0],
  ]) cases.push({ id: `add-witness-key-${entry}-${key}`, entry, key, expected, signerCalls });
}
const vector = { schemaVersion: 1, profile: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  source: { path: 'vectors/add-checkpoint.json', sha256: sha(sourceBytes), caseId: first.id },
  mixedSource: { path: 'vectors/mixed-parameter-set-checkpoint.json', sha256: sha(mixedBytes) },
  liveSource: { path: 'vectors/subtree-live-sign.json', sha256: sha(liveBytes) },
  policySource: { path: 'vectors/add-log-key-policy.json', sha256: sha(policyBytes) },
  origin: source.log.origin, at: source.witness.at, witnessName: source.witness.name,
  logSpkiHex: source.log.ed25519SpkiHex,
  keys: { validSpkiHex: source.witness.spkiHex, ed25519SpkiHex: source.log.ed25519SpkiHex,
    mlDsa44SpkiHex: mixed.mlDsa44.spkiHex },
  requestUtf8Hex: request.toString('hex'), requestBytes: request.length, requestSha256: sha(request),
  signingInputHex: message.toString('hex'), signingInputBytes: message.length,
  signingInputSha256: sha(message),
  responseUtf8Hex: response.toString('hex'), responseBytes: response.length, responseSha256: sha(response),
  monitorNoteUtf8Hex: monitorNote.toString('hex'), monitorNoteBytes: monitorNote.length,
  monitorNoteSha256: sha(monitorNote),
  cases };
writeFileSync(new URL('../vectors/add-witness-preflight.json', import.meta.url),
  `${JSON.stringify(vector, null, 2)}\n`);
