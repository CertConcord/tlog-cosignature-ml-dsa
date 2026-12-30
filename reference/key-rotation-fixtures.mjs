// Runs the cases of vectors/key-rotation.json. Used by the vector builder and the
// Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { mlDsa44RawPublicKey, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey, signedNoteKeyID } from './c2sp-key-id.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { formatTlogProof, parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
// The log keys that signed a checkpoint, or that a witness or a monitor admits.
export const logSets = { old: ['log-old'], both: ['log-old', 'log-new'], new: ['log-new'] };
const publicKey = key => createPublicKey({ key: Buffer.from(key.spkiHex, 'hex'), format: 'der', type: 'spki' });

export function checkpointBody({ origin, size, rootHex }) {
  return `${origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n`;
}
export function buildNote(vector, { checkpoint, lines }) {
  return `${checkpointBody(vector.checkpoints[checkpoint])}\n${lines.map(id => vector.lines[id].text).join('')}`;
}
export function verifierKey({ role, name, algorithm, spkiHex }) {
  const key = publicKey({ spkiHex });
  if (algorithm === 'ml-dsa-87') return (role === 'log' ? mlDsa87C2spVerifierKey : mlDsa87WitnessVerifierKey)(name, key);
  const [type, raw] = algorithm === 'ml-dsa-44' ? [Buffer.from([0x06]), mlDsa44RawPublicKey(key)]
    : [Buffer.from([0x01]), Buffer.from(spkiHex, 'hex').subarray(-32)];
  return `${name}+${signedNoteKeyID(name, type, raw).toString('hex')}+${Buffer.concat([type, raw]).toString('base64')}`;
}
const expandPolicy = (vector, lines) => Buffer.from(lines.map(line => line.replace(/<([a-z0-9-]+)>/g, (_, id) => verifierKey(vector.keys[id])) + '\n').join(''));

async function monitor(vector, note, { origin, witness, admittedLogs, at }) {
  const key = vector.keys[witness];
  const server = createServer((request, response) => { request.resume(); request.on('end', () => response.end(note)); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await getMonitorCheckpoint(`http://127.0.0.1:${server.address().port}/`, origin, { name: key.name, publicKey: publicKey(key), at },
      admittedLogs.map(id => ({ name: vector.keys[id].name, publicKey: publicKey(vector.keys[id]) })));
    return 'VALID';
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return error.code;
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

// The state that the caller stored for this witness name and log. A new key of the
// same witness gets the same state.
const storedState = (vector, state) => state === null ? { size: 0n, timestamp: 0n }
  : { size: BigInt(vector.checkpoints[state.checkpoint].size), root: Buffer.from(vector.checkpoints[state.checkpoint].rootHex, 'hex'), timestamp: BigInt(state.timestamp) };

export async function runCase(vector, item) {
  const { at } = vector;
  const note = buildNote(vector, item);
  const { origin, rootHex } = vector.checkpoints[item.checkpoint];
  const attempt = run => { try { return { value: run() }; } catch (error) { if (typeof error.code !== 'string') throw error; return { error }; } };
  const outcome = { noteSha256: sha(note) };

  if (item.entry === 'getMonitorCheckpoint') return { expected: await monitor(vector, note, { ...item, origin, at }), ...outcome };

  if (item.entry === 'processAddCheckpoint') {
    const witness = vector.keys[item.witness];
    let signerCalls = 0;
    const { value, error } = attempt(() => processAddCheckpoint(`old ${item.old}\n${item.proof.map(hash => Buffer.from(hash, 'hex').toString('base64') + '\n').join('')}\n${note}`, {
      name: witness.name, publicKey: publicKey(witness), at,
      logKeys: value => value === origin ? item.admittedLogs.map(id => ({ name: vector.keys[id].name, publicKey: publicKey(vector.keys[id]) })) : null,
      latest: () => storedState(vector, item.state),
      sign: () => { signerCalls++; return Buffer.from(vector.lines[item.reply].text.split(' ')[2], 'base64').subarray(12); },
    }));
    Object.assign(outcome, { expected: error ? error.code : `HTTP_${value.status}`, signerCalls });
    if (value?.status === 409) outcome.body = value.body;
    if (value?.status !== 200) return outcome;
    const { record } = value;
    outcome.monitorNoteSha256 = sha(record.monitorNote);
    outcome.previous = { size: Number(record.previousSize), rootHex: record.previousRoot.toString('hex'), timestamp: Number(record.previousTimestamp) };
    if (item.checkpoint === 'one') {
      outcome.monitors = {};
      for (const [id, admittedLogs] of Object.entries(logSets))
        outcome.monitors[id] = await monitor(vector, record.monitorNote, { origin, witness: item.witness, admittedLogs, at });
    }
    return outcome;
  }

  const counting = countingForCase(item.id), policy = parseTlogPolicy(expandPolicy(vector, item.policy), counting);
  const { value, error } = attempt(() => item.entry === 'verifyCheckpointPolicy' ? verifyCheckpointPolicy(note, policy, { at })
    : verifyTlogProof(parseTlogProof(formatTlogProof({ index: 0n, proof: [], checkpoint: note })), Buffer.from(rootHex, 'hex'), policy, { at }));
  removeCountMarker(value ?? (error?.code === 'TLOG_POLICY_QUORUM_NOT_MET' ? error : null), counting);
  outcome.expected = error ? error.code : 'VALID';
  if (value) outcome.logs = value.logs.map(log => log.algorithm);
  const witnesses = value?.witnesses ?? error?.witnesses;
  if (witnesses) outcome.counted = witnesses.map(witness => witness.name.toString('latin1'));
  return outcome;
}
