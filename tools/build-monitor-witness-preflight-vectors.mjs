import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { subtreeInput } from '../reference/extension.mjs';
import { parseMonitorCheckpointEnvelope } from '../reference/transport.mjs';

const sourceBytes = readFileSync(new URL('../vectors/monitor-key-snapshot.json', import.meta.url));
const mixedBytes = readFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url));
const liveBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const mixed = JSON.parse(mixedBytes);
const live = JSON.parse(liveBytes);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const note = Buffer.from(source.noteUtf8Hex, 'hex');
assert.equal(note.length, 6408);
assert.equal(sha(note), source.noteSha256);
assert.equal(live.witness.spkiHex, source.witness.spkiHex);
const parsed = parseMonitorCheckpointEnvelope(note.toString('utf8'));
const own = parsed.signatures.find(item => item.name === source.witness.name);
assert(own && own.signature.length === 4635);
const timestamp = own.signature.readBigUInt64BE(0);
assert.equal(timestamp, BigInt(source.witness.at));
const message = subtreeInput({ name: source.witness.name, origin: source.origin,
  start: 0n, end: parsed.size, root: parsed.root, timestamp });

const cases = [
  ['public', 'public', 'VALID', 1],
  ['private', 'private', 'VALID', 1],
  ['public-404', 'public', 'HTTP_404', 1],
  ['private-404', 'private', 'HTTP_404', 1],
  ['missing', 'missing', 'NOTE_KEY_SCHEME', 0],
  ['symmetric', 'symmetric', 'NOTE_KEY_SCHEME', 0],
  ['der-object', 'der-object', 'NOTE_KEY_SCHEME', 0],
  ['ed25519', 'ed25519', 'NOTE_KEY_SCHEME', 0],
  ['ml-dsa-44', 'ml-dsa-44', 'MONITOR_WITNESS_SIGNATURE', 1],
  ['nonstandard-public', 'nonstandard-public', 'NOTE_KEY_SCHEME', 0],
  ['shaped', 'shaped', 'NOTE_KEY_SCHEME', 0],
  ['prototype-only-public', 'prototype-only-public', 'NOTE_KEY_SCHEME', 0],
  ['bad-origin', 'symmetric', 'MONITOR_HTTP_URL', 0],
  ['bad-time', 'symmetric', 'MONITOR_TIME', 0],
  ['bad-log-policy', 'symmetric', 'MONITOR_POLICY', 0],
  ['bad-name', 'symmetric', 'SUBTREE_NAME', 0],
  ['held-prototype-change', 'public', 'VALID', 1],
].map(([suffix, key, expected, requests]) => ({
  id: `monitor-witness-preflight-${suffix}`, key, expected, requests,
  ...(suffix === 'public-404' || suffix === 'private-404' ? { responseStatus: 404 } : {}),
  ...(suffix === 'held-prototype-change' ? { mutation: 'prototype' } : {}),
  ...(suffix.startsWith('bad-') ? { invalid: suffix.slice(4) } : {}),
}));
const vector = { schemaVersion: 1, profile: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  source: { path: 'vectors/monitor-key-snapshot.json', sha256: sha(sourceBytes) },
  mixedSource: { path: 'vectors/mixed-parameter-set-checkpoint.json', sha256: sha(mixedBytes) },
  liveSource: { path: 'vectors/subtree-live-sign.json', sha256: sha(liveBytes) },
  origin: source.origin, witnessName: source.witness.name, at: source.witness.at,
  witnessSpkiHex: source.witness.spkiHex, logSpkiHex: source.correctLogSpkiHex,
  ed25519SpkiHex: source.correctLogSpkiHex, mlDsa44SpkiHex: mixed.mlDsa44.spkiHex,
  noteUtf8Hex: note.toString('hex'), noteBytes: note.length, noteSha256: sha(note),
  signingInputHex: message.toString('hex'), signingInputBytes: message.length,
  signingInputSha256: sha(message),
  cases };
writeFileSync(new URL('../vectors/monitor-witness-preflight.json', import.meta.url),
  `${JSON.stringify(vector, null, 2)}\n`);
