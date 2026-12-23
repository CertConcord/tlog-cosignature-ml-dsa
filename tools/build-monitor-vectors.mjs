// Freeze tlog-witness monitor checkpoints produced by two add-checkpoint exchanges.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { monitorPath, processAddCheckpoint, processMonitorCheckpoint } from '../reference/add-checkpoint.mjs';
import { consistencyProof, leafHash, treeHash } from './merkle-consistency-tree.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const witnessPrivate = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
const origin = 'log.example/monitored';
const log = generateKeyPairSync('ed25519');
const logRaw = log.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
const logKeyID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([0x01]), logRaw])).digest().subarray(0, 4);
const leaves = Array.from({ length: 13 }, (_, index) => leafHash(Buffer.from(`certconcord-monitor-leaf-${index}`, 'ascii')));
const note = n => {
  const body = `${origin}\n${n}\n${treeHash(leaves.slice(0, n)).toString('base64')}\n`;
  const signature = sign(null, Buffer.from(body), log.privateKey);
  // An unrelated cosigner line is not retained in the monitor checkpoint.
  return `${body}\n— ${origin} ${Buffer.concat([logKeyID, signature]).toString('base64')}\n— other.example/witness AAAAAAAAAAAAAAAA\n`;
};
const wire = (old, n) => `old ${old}\n${consistencyProof(old, leaves.slice(0, n)).map(h => h.toString('base64') + '\n').join('')}\n${note(n)}`;

let state = { size: 0n, timestamp: 0n };
const store = new Map();
const exchanges = [];
for (const [old, n, at] of [[0, 7, 1700000000], [7, 13, 1700003600]]) {
  const result = processAddCheckpoint(wire(old, n), {
    name: source.witness.name, publicKey: witnessPublic, at,
    logKeys: value => (value === origin ? [{ name: origin, publicKey: log.publicKey }] : null),
    latest: () => state,
    sign: message => sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }),
  });
  if (result.status !== 200 || result.record.previousSize !== state.size) throw new Error('exchange failed');
  state = result.record;
  store.set(monitorPath(origin).slice(0, 64), result.record.monitorNote);
  exchanges.push({ oldSize: old, size: n, at, monitorNoteUtf8Hex: Buffer.from(result.record.monitorNote).toString('hex'),
    monitorNoteSha256: hash(Buffer.from(result.record.monitorNote)) });
}
const lookup = value => store.get(value) ?? null;
const path = monitorPath(origin);
const paths = [
  { id: 'monitor-latest', path, status: 200 },
  { id: 'monitor-never-cosigned', path: monitorPath('other.example/log'), status: 404 },
  { id: 'monitor-uppercase-hash', path: path.slice(0, 64).toUpperCase() + '/checkpoint', status: 404 },
  { id: 'monitor-short-hash', path: path.slice(2), status: 404 },
  { id: 'monitor-extra-segment', path: path + '/', status: 404 },
];
for (const item of paths) {
  const result = processMonitorCheckpoint(item.path, lookup);
  if (result.status !== item.status) throw new Error(item.id);
  if (item.status === 200 && result.body !== store.get(path.slice(0, 64))) throw new Error('latest note');
}
const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { sourceLiveVectorSha256: hash(sourceBytes) },
  witness: { name: source.witness.name, spkiHex: source.witness.spkiHex },
  log: { origin, originSha256: path.slice(0, 64), ed25519SpkiHex: log.publicKey.export({ format: 'der', type: 'spki' }).toString('hex'),
    keyIDHex: logKeyID.toString('hex') },
  leafPrefixAscii: 'certconcord-monitor-leaf-', roots: { 7: treeHash(leaves.slice(0, 7)).toString('hex'), 13: treeHash(leaves).toString('hex') },
  exchanges,
  cases: paths.map(item => ({ id: item.id, path: item.path, status: item.status, expected: `HTTP_${item.status}` })),
  maxAgeCases: [
    { id: 'monitor-max-age-within', at: exchanges.at(-1).at + 3600, maxAge: 3600, expected: 'VALID' },
    { id: 'monitor-max-age-stale', at: exchanges.at(-1).at + 3601, maxAge: 3600, expected: 'MONITOR_STALE' },
    { id: 'monitor-max-age-unset', at: exchanges.at(-1).at + 86400, maxAge: null, expected: 'VALID' },
  ],
};
writeFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('monitor vectors', exchanges.map(item => `${item.size}:${Buffer.from(item.monitorNoteUtf8Hex, 'hex').length}`).join(' '),
  paths.map(item => `${item.id}:${item.status}`).join(' '));
