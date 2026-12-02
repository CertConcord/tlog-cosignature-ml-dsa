// Deterministic Ed25519 log signatures and a frozen ML-DSA-87 witness reply.
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const first = source.cases.find(item => item.id === 'add-first-cosign-0-to-7');
if (!first || first.status !== 200) throw new Error('source case');
const response = Buffer.from(first.responseUtf8Hex, 'hex');
const responseMatch = /^— (\S+) (\S+)\n$/u.exec(response.toString('utf8'));
if (!responseMatch || responseMatch[1] !== source.witness.name) throw new Error('source response');
const origin = source.log.origin;
const root = Buffer.from(source.roots['7'], 'hex');
const body = `${origin}\n7\n${root.toString('base64')}\n`;
const lines = [], spkis = [];
const sha = bytes => createHash('sha256').update(bytes).digest();
const hexSha = bytes => sha(bytes).toString('hex');
const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
for (let index = 0; index < 64; index++) {
  const seed = sha(Buffer.from(`certconcord/tlog-64-log-keys/v1/${index}\n`, 'ascii'));
  const privateKey = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: 'der', type: 'pkcs8' });
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const hint = sha(Buffer.concat([Buffer.from(origin + '\n', 'utf8'), Buffer.from([1]), spki.subarray(-32)])).subarray(0, 4);
  const signature = sign(null, Buffer.from(body), privateKey);
  lines.push(`— ${origin} ${Buffer.concat([hint, signature]).toString('base64')}\n`);
  spkis.push(spki.toString('hex'));
}
if (new Set(lines).size !== 64) throw new Error('distinct log keys');
const note64 = body + '\n' + lines.join('');
const note65 = note64 + lines[0];
const request64 = 'old 0\n\n' + note64;
const request65 = 'old 0\n\n' + note65;
const monitor65 = note64 + response.toString('utf8');
const monitor66 = note65 + response.toString('utf8');
const fields = {
  request64, request65, response: response.toString('utf8'), monitor65, monitor66,
};
const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2', sourceCase: first.id,
  seedLabel: 'certconcord/tlog-64-log-keys/v1/{index}\\n',
  origin, size: 7, rootHex: root.toString('hex'), at: source.witness.at,
  witnessName: source.witness.name, witnessSpkiHex: source.witness.spkiHex, logSpkiHex: spkis,
  inputSignatureCount: 64, monitorSignatureCount: 65, rejectedMonitorSignatureCount: 66,
  ...Object.fromEntries(Object.entries(fields).flatMap(([name, text]) => {
    const bytes = Buffer.from(text, 'utf8');
    return [[name + 'Utf8Hex', bytes.toString('hex')], [name + 'Bytes', bytes.length], [name + 'Sha256', hexSha(bytes)]];
  })),
  cases: [
    { id: 'monitor-65-64-log-request', target: 'request64', expected: 'VALID' },
    { id: 'monitor-65-65-log-request', target: 'request65', expected: 'CHECKPOINT_SIGNATURE_LIMIT' },
    { id: 'monitor-65-64-log-plus-witness', target: 'monitor65', expected: 'VALID' },
    { id: 'monitor-65-65-log-plus-witness', target: 'monitor66', expected: 'CHECKPOINT_SIGNATURE_LIMIT' },
  ],
};
writeFileSync(new URL('../vectors/monitor-65-signatures.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('Fixed request/monitor bytes', vector.request64Bytes, vector.request65Bytes,
  vector.monitor65Bytes, vector.monitor66Bytes);
