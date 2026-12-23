// Freeze a maximum add-checkpoint POST with 64 distinct log signatures and an opaque extension.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpointBytes, processMonitorCheckpoint, monitorPath } from '../reference/add-checkpoint.mjs';
import { maxMonitorCheckpointBytes, parseMonitorCheckpointEnvelope } from '../reference/transport.mjs';

const sourceBytes = readFileSync(new URL('../vectors/monitor-65-signatures.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const witnessBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const witnessFixture = JSON.parse(witnessBytes);
const witnessPrivate = createPrivateKey({ key: Buffer.from(witnessFixture.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
const hash = bytes => createHash('sha256').update(bytes).digest();
const sha = bytes => hash(bytes).toString('hex');
const raw = bytes => ({ bytes: bytes.length, sha256: sha(bytes) });
const origin = source.origin;
const name = 'w'.repeat(255);
const prefix = 'old 0\n\n';
const base = `${origin}\n7\n${Buffer.from(source.rootHex, 'hex').toString('base64')}\n`;
const seedPrefix = Buffer.from('302e020100300506032b657004220420', 'hex');
const keys = source.logSpkiHex.map((expected, index) => {
  const seed = hash(Buffer.from(`certconcord/tlog-64-log-keys/v1/${index}\n`));
  const privateKey = createPrivateKey({ key: Buffer.concat([seedPrefix, seed]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  assert.equal(spki.toString('hex'), expected);
  const id = hash(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]), spki.subarray(-32)])).subarray(0, 4);
  return { privateKey, publicKey, id };
});
assert.equal(keys.length, 64);
const logLineBytes = Buffer.byteLength(`— ${origin} ${Buffer.alloc(68).toString('base64')}\n`);
const extensionBytes = 1048576 - Buffer.byteLength(prefix) - Buffer.byteLength(base) - 2 - keys.length * logLineBytes;
const body = base + 'x'.repeat(extensionBytes) + '\n';
const signatures = keys.map(({ privateKey }) => sign(null, Buffer.from(body), privateKey));
const lines = keys.map(({ id }, index) =>
  `— ${origin} ${Buffer.concat([id, signatures[index]]).toString('base64')}\n`);
assert.equal(new Set(lines).size, 64);
const request = Buffer.from(prefix + body + '\n' + lines.join(''));
assert.equal(request.length, 1048576);
const responseSettings = { name, publicKey: witnessPublic, at: source.at,
  logKeys: () => keys.map(({ publicKey }) => ({ name: origin, publicKey })),
  latest: () => ({ size: 0n, timestamp: 0n }),
  sign(message) { return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); } };
const result = processAddCheckpointBytes(request, responseSettings);
assert.equal(result.status, 200);
const response = Buffer.from(result.body);
const monitor = Buffer.from(result.record.monitorNote);
assert.equal(monitor.length, maxMonitorCheckpointBytes);
assert.equal(parseMonitorCheckpointEnvelope(monitor.toString()).signatures.length, 65);
assert.equal(processMonitorCheckpoint(monitorPath(origin), () => monitor.toString()).status, 200);
const tooLargePost = Buffer.from(prefix + base + 'x'.repeat(extensionBytes + 1) + '\n\n' + lines.join(''));
assert.equal(tooLargePost.length, request.length + 1);
assert.equal(processAddCheckpointBytes(tooLargePost, responseSettings).status, 400);
const insertionOffset = Buffer.byteLength(base) + extensionBytes;
assert.equal(monitor[insertionOffset], 0x0a);
const tooLargeMonitor = Buffer.concat([monitor.subarray(0, insertionOffset), Buffer.from('x'), monitor.subarray(insertionOffset)]);
assert.equal(tooLargeMonitor.at(-1), 0x0a);
assert.equal(tooLargeMonitor.length, maxMonitorCheckpointBytes + 1);
assert.throws(() => processMonitorCheckpoint(monitorPath(origin), () => tooLargeMonitor.toString()), { code: 'MONITOR_POLICY' });

const vector = { schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sourceLogVectorSha256: sha(sourceBytes), sourceWitnessVectorSha256: sha(witnessBytes),
  origin, size: 7, rootHex: source.rootHex, at: source.at, witnessName: name,
  witnessSpkiHex: witnessPublic.export({ format: 'der', type: 'spki' }).toString('hex'),
  prefixAscii: prefix, baseBodyAscii: base, extensionAscii: 'x', extensionBytes, logLineBytes,
  logSignatureHex: signatures.map(value => value.toString('hex')),
  request: raw(request), response: { utf8Hex: response.toString('hex'), ...raw(response) },
  monitor: raw(monitor), tooLargePost: raw(tooLargePost),
  tooLargeMonitor: { ...raw(tooLargeMonitor), insertionAscii: 'x', insertionOffset },
  boundaryCases: [
    { id: 'combined-maximum-post', expected: 'HTTP_200' },
    { id: 'combined-maximum-monitor-get', expected: 'VALID' },
    { id: 'combined-post-over-limit', expected: 'HTTP_400' },
    { id: 'combined-monitor-over-limit', expected: 'MONITOR_RESPONSE' },
  ] };
writeFileSync(new URL('../vectors/combined-capacity.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('Frozen combined request and monitor bytes', request.length, monitor.length);
