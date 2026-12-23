// Freeze one byte-level exchange for each selected checkpoint extension boundary.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpointBytes, processMonitorCheckpoint, monitorPath } from '../reference/add-checkpoint.mjs';
import { encodeSubtreeRequest, maxMonitorCheckpointBytes, parseCheckpointEnvelope, parseMonitorCheckpointEnvelope } from '../reference/transport.mjs';
import { subtreeInput } from '../reference/extension.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const witnessSource = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const witnessFixture = JSON.parse(witnessSource);
const witnessPrivate = createPrivateKey({ key: Buffer.from(witnessFixture.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
const logPrivate = createPrivateKey({ key: Buffer.from('302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'), format: 'der', type: 'pkcs8' });
const logPublic = createPublicKey(logPrivate);
const origin = 'extension.example/log';
const root = createHash('sha256').update(Buffer.from([0])).update('extension-leaf').digest();
const logSpki = logPublic.export({ format: 'der', type: 'spki' });
const logID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]), logSpki.subarray(-32)])).digest().subarray(0, 4);
const prefix = 'old 0\n\n';
const base = `${origin}\n1\n${root.toString('base64')}\n`;
const at = 1700000000;

function makeRequest(extensions) {
  const body = base + extensions.map(line => line + '\n').join('');
  const logSignature = sign(null, Buffer.from(body), logPrivate);
  const logLine = `— ${origin} ${Buffer.concat([logID, logSignature]).toString('base64')}\n`;
  return { body, logLine, request: Buffer.from(`${prefix}${body}\n${logLine}`), logSignature };
}

function exchange(name, extensions, { tamper = false } = {}) {
  const made = makeRequest(extensions);
  if (tamper) {
    made.request = Buffer.from(made.request.toString().replace('opaque: v1', 'opaque: v2'));
  }
  let signCalls = 0;
  let signingInput;
  const settings = { name: witnessFixture.witness.name, publicKey: witnessPublic, at,
    logKeys: value => value === origin ? [{ name: origin, publicKey: logPublic }] : null,
    latest: () => ({ size: 0n, timestamp: 0n }),
    sign(message) { signCalls++; signingInput = Buffer.from(message); return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
  };
  const result = processAddCheckpointBytes(made.request, settings);
  assert.equal(result.status, tamper ? 403 : 200);
  assert.equal(signCalls, tamper ? 0 : 1);
  const vector = { id: name, extensions, request: raw(made.request), logSignatureHex: made.logSignature.toString('hex'),
    expected: `HTTP_${result.status}`, signCalls };
  if (result.status === 200) {
    vector.signingInput = raw(signingInput);
    vector.response = raw(Buffer.from(result.body));
    vector.monitor = raw(Buffer.from(result.record.monitorNote));
  }
  return vector;
}

const cases = [exchange('extension-none', []), exchange('extension-one', ['opaque: v1']),
  exchange('extension-multiple', ['opaque: v1', 'emoji: 🌲']),
  exchange('extension-tampered-log-signature', ['opaque: v1'], { tamper: true })];
assert.equal(cases[0].signingInput.sha256, cases[1].signingInput.sha256);
assert.equal(cases[1].signingInput.sha256, cases[2].signingInput.sha256);
assert.equal(cases[1].request.bytes, cases[3].request.bytes);

const subtreeContext = { name: witnessFixture.witness.name, origin, start: 0n, end: 1n, root, timestamp: 0n };
const subtreeSignature = sign(null, subtreeInput(subtreeContext), { key: witnessPrivate, context: Buffer.alloc(0) });
function subtreeCase(item, extensionText) {
  const request = Buffer.from(item.request.utf8Hex, 'hex').toString('utf8');
  const body = request.slice(prefix.length, request.indexOf('\n\n', prefix.length) + 1);
  const witnessLine = Buffer.from(item.response.utf8Hex, 'hex').toString('utf8');
  const checkpoint = body + '\n' + witnessLine;
  const wire = Buffer.from(encodeSubtreeRequest({ checkpoint, start: 0n, end: 1n, root, proof: [] }));
  assert.equal(checkpoint.includes(extensionText), true);
  return { id: item.id, request: raw(wire), checkpoint: raw(Buffer.from(checkpoint)) };
}
const subtree = { signingInput: raw(subtreeInput(subtreeContext)), signatureHex: subtreeSignature.toString('hex'),
  response: raw(Buffer.from(subtreeSignature.toString('base64') + '\n')),
  cases: [subtreeCase(cases[1], 'opaque: v1'),
    subtreeCase({ ...cases[1], request: cases[3].request }, 'opaque: v2')] };

const witnessMaxName = 'w'.repeat(255);
const logLineBytes = Buffer.byteLength(`— ${origin} ${Buffer.alloc(68).toString('base64')}\n`);
const extensionBytes = 1048576 - Buffer.byteLength(prefix) - Buffer.byteLength(base) - 1 - logLineBytes - 1;
const largeMade = makeRequest(['x'.repeat(extensionBytes)]);
assert.equal(largeMade.request.length, 1048576);
let largeInput;
const largeSettings = { name: witnessMaxName, publicKey: witnessPublic, at,
  logKeys: value => value === origin ? [{ name: origin, publicKey: logPublic }] : null,
  latest: () => ({ size: 0n, timestamp: 0n }),
  sign(message) { largeInput = Buffer.from(message); return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
};
const largeResult = processAddCheckpointBytes(largeMade.request, largeSettings);
assert.equal(largeResult.status, 200);
const largeMonitor = Buffer.from(largeResult.record.monitorNote);
const extensionEnd = Buffer.byteLength(base) + extensionBytes;
assert.equal(largeMonitor[extensionEnd], 0x0a);
const overLimitMonitor = Buffer.concat([largeMonitor.subarray(0, extensionEnd),
  Buffer.from('x'), largeMonitor.subarray(extensionEnd)]);
assert.equal(overLimitMonitor.at(-1), 0x0a);
assert.equal(largeMonitor.length, maxMonitorCheckpointBytes);
assert.equal(parseMonitorCheckpointEnvelope(largeResult.record.monitorNote).signatures.length, 2);
assert.throws(() => parseCheckpointEnvelope(largeResult.record.monitorNote), { code: 'CHECKPOINT_ENCODING' });
assert.equal(processMonitorCheckpoint(monitorPath(origin), () => largeResult.record.monitorNote).status, 200);
assert.throws(() => processMonitorCheckpoint(monitorPath(origin), () => overLimitMonitor.toString()), { code: 'MONITOR_POLICY' });
assert.throws(() => parseMonitorCheckpointEnvelope(overLimitMonitor.toString()), { code: 'CHECKPOINT_ENCODING' });
const large = { prefixAscii: prefix, baseBodyAscii: base, extensionAscii: 'x', extensionBytes,
  request: { bytes: largeMade.request.length, sha256: sha(largeMade.request) },
  logSignatureHex: largeMade.logSignature.toString('hex'),
  witnessName: witnessMaxName, signingInput: raw(largeInput), response: raw(Buffer.from(largeResult.body)),
  monitor: { bytes: largeMonitor.length, sha256: sha(largeMonitor) },
  overLimit: { insertionAscii: 'x', insertionOffset: extensionEnd,
    bytes: overLimitMonitor.length, sha256: sha(overLimitMonitor) } };

const vector = { schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sourceLiveVectorSha256: sha(witnessSource),
  log: { origin, spkiHex: logSpki.toString('hex'), keyIDHex: logID.toString('hex') },
  witness: { name: witnessFixture.witness.name,
    spkiHex: witnessPublic.export({ format: 'der', type: 'spki' }).toString('hex'), at },
  rootHex: root.toString('hex'), cases, subtree, large,
  boundaryCases: [
    { id: 'extension-maximum-post', expected: 'HTTP_200' },
    { id: 'extension-maximum-monitor-get', expected: 'VALID' },
    { id: 'extension-post-over-limit', expected: 'HTTP_400' },
    { id: 'extension-monitor-over-limit', expected: 'MONITOR_RESPONSE' },
  ],
  bounds: { postBytes: 1048576, minimalPostPrefixBytes: 7, witnessLineBytes: 6449,
    maxMonitorBytes: maxMonitorCheckpointBytes } };
writeFileSync(new URL('../vectors/checkpoint-extensions.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log(`frozen ${cases.length} extension cases and ${large.request.bytes}-byte boundary POST`);
