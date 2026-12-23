// Freeze signed monitor checkpoints and add-checkpoint replies around the safe-integer sum boundary.
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { parseAddCheckpointRequest } from '../reference/add-checkpoint.mjs';
import { parseCheckpointEnvelope } from '../reference/transport.mjs';

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const source = read('../vectors/subtree-live-sign.json');
const monitor = read('../vectors/monitor-checkpoint.json');
const add = read('../vectors/add-checkpoint.json');
const privateKey = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey);
const name = source.witness.name;
const hint = mlDsa87KeyID(name, publicKey);
const baseMonitor = Buffer.from(monitor.exchanges.at(-1).monitorNoteUtf8Hex, 'hex').toString('utf8');
const monitorCheckpoint = parseCheckpointEnvelope(baseMonitor);
const logLine = baseMonitor.split('\n\n')[1].split('\n')[0];
const request = Buffer.from(add.cases.find(item => item.id === 'add-extend-7-to-13').wireUtf8Hex, 'hex');
const addCheckpoint = parseAddCheckpointRequest(request.toString('utf8')).checkpoint;
const signedLine = (checkpoint, timestamp) => {
  const context = { name, origin: checkpoint.origin, start: 0n, end: checkpoint.size, root: checkpoint.root, timestamp };
  const signature = sign(null, subtreeInput(context), { key: privateKey, context: Buffer.alloc(0) });
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(timestamp);
  return `— ${name} ${Buffer.concat([hint, stamp, signature]).toString('base64')}\n`;
};
const samples = [
  { id: 'exact-sum-accept', at: Number.MAX_SAFE_INTEGER, maxFutureSkew: 2, timestamp: 9007199254740993n,
    monitorExpected: 'VALID', addExpected: 'VALID' },
  { id: 'rounded-sum-reject', at: Number.MAX_SAFE_INTEGER, maxFutureSkew: 4, timestamp: 9007199254740996n,
    monitorExpected: 'MONITOR_WITNESS_TIME', addExpected: 'ADD_CHECKPOINT_RESPONSE_TIME' },
].map(item => {
  const monitorNote = Buffer.from(`${monitorCheckpoint.body}\n${logLine}\n${signedLine(monitorCheckpoint, item.timestamp)}`);
  const addResponse = Buffer.from(signedLine(addCheckpoint, item.timestamp));
  return { ...item, timestamp: item.timestamp.toString(), exactUpperBound: (BigInt(item.at) + BigInt(item.maxFutureSkew)).toString(),
    monitorNoteHex: monitorNote.toString('hex'), monitorNoteSha256: sha(monitorNote),
    addResponseHex: addResponse.toString('hex'), addResponseSha256: sha(addResponse) };
});
const vector = { schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { sourceLiveVectorSha256: sha(readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url))),
    monitorVectorSha256: sha(readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url))),
    addVectorSha256: sha(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url))) },
  witness: { name, spkiHex: source.witness.spkiHex },
  log: { origin: monitor.log.origin, ed25519SpkiHex: monitor.log.ed25519SpkiHex },
  monitorPath: `${monitor.log.originSha256}/checkpoint`,
  addRequestHex: request.toString('hex'), addRequestSha256: sha(request),
  samples,
  cases: samples.flatMap(item => [
    { id: `future-skew-monitor-${item.id}`, sample: item.id, operation: 'monitor', expected: item.monitorExpected },
    { id: `future-skew-add-${item.id}`, sample: item.id, operation: 'add-checkpoint', expected: item.addExpected },
  ]) };
writeFileSync(new URL('../vectors/future-skew-boundaries.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('future-skew vectors', samples.map(item => `${item.id}:${item.timestamp}/${item.exactUpperBound}`).join(' '));
