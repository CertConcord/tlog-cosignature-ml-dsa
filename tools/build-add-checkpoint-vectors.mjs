// Freeze experimental ML-DSA-87 add-checkpoint request wires, witness state and responses.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';
import { verifyCosignature } from '../reference/extension.mjs';
import { consistencyProof, leafHash, treeHash } from './merkle-consistency-tree.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const witnessPrivate = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
const witnessName = source.witness.name;
const origin = 'log.example/add-checkpoint';
const log = generateKeyPairSync('ed25519');
const logRaw = log.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
const logKeyID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([0x01]), logRaw])).digest().subarray(0, 4);
const leaves = Array.from({ length: 20 }, (_, index) => leafHash(Buffer.from(`certconcord-add-checkpoint-leaf-${index}`, 'ascii')));
const root = n => treeHash(leaves.slice(0, n));
const otherRoot = createHash('sha256').update('certconcord-add-checkpoint-other-root').digest();
const at = 1700000000;

function note({ size, rootHash = root(size), logOrigin = origin, signer = 'log', flip = false }) {
  const body = `${logOrigin}\n${size}\n${rootHash.toString('base64')}\n`;
  let line;
  if (signer === 'log') {
    const signature = sign(null, Buffer.from(body), log.privateKey);
    if (flip) signature[0] ^= 1;
    line = `— ${logOrigin} ${Buffer.concat([logKeyID, signature]).toString('base64')}\n`;
  } else {
    line = `— unknown.example/log ${Buffer.concat([Buffer.alloc(4), Buffer.alloc(64)]).toString('base64')}\n`;
  }
  return `${body}\n${line}`;
}
const wire = (old, proof, checkpoint, oldText = String(old)) =>
  `old ${oldText}\n${proof.map(h => h.toString('base64') + '\n').join('')}\n${checkpoint}`;
const flipFirst = proof => proof.map((h, i) => { const copy = Buffer.from(h); if (i === 0) copy[0] ^= 1; return copy; });

const cases = [
  { id: 'add-first-cosign-0-to-7', state: 0, wire: wire(0, [], note({ size: 7 })), status: 200 },
  { id: 'add-extend-7-to-13', state: 7, wire: wire(7, consistencyProof(7, leaves.slice(0, 13)), note({ size: 13 })), status: 200 },
  { id: 'add-equal-size-13', state: 13, wire: wire(13, [], note({ size: 13 })), status: 200 },
  { id: 'add-extend-13-to-20', state: 13, wire: wire(13, consistencyProof(13, leaves), note({ size: 20 })), status: 200 },
  { id: 'add-extend-8-to-20', state: 8, wire: wire(8, consistencyProof(8, leaves), note({ size: 20 })), status: 200 },
  { id: 'add-proof-for-other-old-size', state: 8, wire: wire(8, consistencyProof(7, leaves), note({ size: 20 })), status: 422 },
  { id: 'add-checkpoint-size-root-mismatch', state: 1,
    wire: wire(1, consistencyProof(1, leaves.slice(0, 2)), note({ size: 3, rootHash: root(2) })), status: 422 },
  { id: 'add-stale-old-size', state: 7, wire: wire(0, [], note({ size: 9 })), status: 409 },
  { id: 'add-old-greater-than-size', state: 13, wire: wire(14, [], note({ size: 13 })), status: 400 },
  { id: 'add-bad-proof-byte', state: 13, wire: wire(13, flipFirst(consistencyProof(13, leaves)), note({ size: 20 })), status: 422 },
  { id: 'add-proof-with-old-zero', state: 0, wire: wire(0, [root(4)], note({ size: 7 })), status: 422 },
  { id: 'add-equal-size-different-root', state: 13, wire: wire(13, [], note({ size: 13, rootHash: otherRoot })), status: 422 },
  { id: 'add-empty-tree-wrong-root', state: 0, wire: wire(0, [], note({ size: 0, rootHash: otherRoot })), status: 422 },
  { id: 'add-unknown-origin', state: 0, wire: wire(0, [], note({ size: 7, logOrigin: 'other.example/log' })), status: 404 },
  { id: 'add-no-trusted-log-signature', state: 0, wire: wire(0, [], note({ size: 7, signer: 'unknown' })), status: 403 },
  { id: 'add-failing-log-signature', state: 0, wire: wire(0, [], note({ size: 7, flip: true })), status: 403 },
  { id: 'add-old-size-leading-zero', state: 7, wire: wire(7, consistencyProof(7, leaves.slice(0, 13)), note({ size: 13 }), '07'), status: 400 },
  { id: 'add-64-proof-lines', state: 7, wire: wire(7, Array.from({ length: 64 }, () => root(1)), note({ size: 13 })), status: 400 },
];

const settingsFor = state => ({
  name: witnessName, publicKey: witnessPublic, at,
  logKeys: value => (value === origin ? [{ name: origin, publicKey: log.publicKey }] : null),
  latest: () => (state === 0 ? { size: 0n, timestamp: 0n } : { size: BigInt(state), root: root(state), timestamp: 1n }),
  sign: message => sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }),
});
for (const item of cases) {
  const result = processAddCheckpoint(item.wire, settingsFor(item.state));
  if (result.status !== item.status) throw new Error(`${item.id}: ${result.status}`);
  item.body = result.body;
  item.contentType = result.contentType ?? null;
  if (result.status === 200) {
    const size = BigInt(item.wire.split('\n\n')[1].split('\n')[1]);
    if (result.record.size !== size || !result.record.root.equals(root(Number(size)))) throw new Error(`${item.id}: record`);
    const payload = Buffer.from(result.body.trimEnd().split(' ').at(-1), 'base64');
    const context = { name: witnessName, origin, start: 0n, end: size, root: root(Number(size)), timestamp: BigInt(at) };
    if (!verifyCosignature(context, payload.subarray(12), witnessPublic)) throw new Error(`${item.id}: response`);
  }
}

const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { sourceLiveVectorSha256: hash(sourceBytes) },
  witness: { name: witnessName, spkiHex: source.witness.spkiHex, at },
  log: { origin, ed25519SpkiHex: log.publicKey.export({ format: 'der', type: 'spki' }).toString('hex'), keyIDHex: logKeyID.toString('hex') },
  leafPrefixAscii: 'certconcord-add-checkpoint-leaf-', leafCount: leaves.length, otherRootHex: otherRoot.toString('hex'),
  roots: Object.fromEntries([0, 1, 2, 3, 7, 8, 9, 13, 20].map(n => [n, root(n).toString('hex')])),
  cases: cases.map(item => ({ id: item.id, stateSize: item.state, status: item.status, expected: `HTTP_${item.status}`,
    wireUtf8Hex: Buffer.from(item.wire).toString('hex'), wireBytes: Buffer.byteLength(item.wire), wireSha256: hash(Buffer.from(item.wire)),
    responseUtf8Hex: Buffer.from(item.body).toString('hex'), contentType: item.contentType })),
  clientCases: [{ id: 'client-ignores-malformed-unknown-key-line', requestCase: 'add-extend-7-to-13', expected: 'VALID',
    responseUtf8Hex: Buffer.from('\u2014 other.example/witness not-base64!\n' + cases.find(item => item.id === 'add-extend-7-to-13').body).toString('hex') }],
};
writeFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('add-checkpoint vectors', cases.map(item => `${item.id}:${item.status}`).join(' '));
