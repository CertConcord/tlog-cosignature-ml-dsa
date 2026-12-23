// Asks the witnesses of a C2SP tlog-policy file to cosign one checkpoint and adds the
// lines that verify. The caller owns the tiles, the clock, the time limit and the
// decision to publish the result.
import { addCheckpointEndpoint, admitResponseKey, responseLine, sendAddCheckpoint } from './add-checkpoint-client.mjs';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { maxConsistencyProofHashes } from './consistency.mjs';
import { admittedPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { consistencyProofFromTiles, requiredTiles } from './tlog-tiles.mjs';
import { maxCheckpointBytes, maxCheckpointSignatures, parseCheckpointEnvelope } from './transport.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// A policy URL is one character for each octet. The result is the address that the
// client posts to, so two spellings of one prefix give one group.
function witnessTarget(url) {
  try { return addCheckpointEndpoint(strictUtf8.decode(Buffer.from(url, 'latin1'))); } catch { return null; }
}

function applyPolicy(note, policy, settings) {
  try { return verifyCheckpointPolicy(note, policy, settings); } catch (error) {
    if (error.code === 'TLOG_POLICY_QUORUM_NOT_MET') return null;
    throw error;
  }
}

// Sends at most two requests to each submission URL of the policy. `clock` returns
// the current time in seconds. `readTile(path)` returns the bytes of a hash tile of
// the checkpoint's tree. `signal` ends the wait: open witnesses are then recorded as
// aborted and the lines received so far are kept.
export async function collectWitnessLines(note, policy, { clock, maxFutureSkew = 30, readTile, signal } = {}) {
  const admitted = admittedPolicy(policy);
  requireValue(typeof clock === 'function' && typeof readTile === 'function' && signal instanceof AbortSignal &&
    Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0, 'WITNESS_COLLECT_SETTINGS');
  const now = () => {
    const at = clock();
    requireValue(Number.isSafeInteger(at) && at >= 0, 'WITNESS_COLLECT_CLOCK');
    return at;
  };
  const checkpoint = parseCheckpointEnvelope(note);
  // One name and key ID may occur once in a checkpoint, so a second line would spoil it.
  requireValue(!admitted.witnesses.some(({ key }) => checkpoint.signatures.some(line =>
    line.name === key.name && line.keyID.equals(key.keyID))), 'WITNESS_COLLECT_LISTED_LINE');
  // Refuses a checkpoint that lacks a valid signature of a listed log.
  const started = now();
  applyPolicy(note, policy, { at: started, maxFutureSkew });
  const logLines = logSignatureStatus(checkpoint, admitted.logs.map(({ key }) => key), { at: started, maxFutureSkew }).lines;
  const requestText = (oldSize, proof) =>
    `old ${oldSize}\n${proof.map(hash => hash.toString('base64') + '\n').join('')}\n${checkpoint.body}\n${logLines.join('')}`;

  const records = admitted.witnesses.map(({ name, key, url }) => ({ key: admitResponseKey(key.name, key.publicKey), line: null, target: url === undefined ? null : witnessTarget(url),
    report: { name: Buffer.from(name, 'latin1'), keyName: key.name, keyIDHex: key.keyID.toString('hex'), result: url === undefined ? 'WITNESS_NO_URL' : 'WITNESS_URL' } }));
  const groups = Map.groupBy(records.filter(({ target }) => target !== null), ({ target }) => target);

  // Rejects when the signal fires, also while a tile read is open.
  let stop;
  const stopped = new Promise((_, reject) => { stop = () => reject(failure('WITNESS_ABORTED')); });
  stopped.catch(() => {});
  if (signal.aborted) stop();
  else signal.addEventListener('abort', stop, { once: true });

  const tiles = new Map();
  const tile = path => {
    if (!tiles.has(path)) tiles.set(path, (async () => readTile(path))().catch(() => { throw failure('WITNESS_TILE'); }));
    return tiles.get(path);
  };
  async function proofFrom(oldSize) {
    if (oldSize === checkpoint.size) return [];
    const paths = requiredTiles(checkpoint.size, 0n, oldSize).map(({ path }) => path);
    const data = await Promise.race([stopped, Promise.all(paths.map(tile))]);
    const { proof } = consistencyProofFromTiles(checkpoint, oldSize, new Map(paths.map((path, index) => [path, data[index]])));
    requireValue(proof.length <= maxConsistencyProofHashes, 'WITNESS_PROOF_LIMIT');
    return proof;
  }
  async function send(target, oldSize, proof) {
    try { return await sendAddCheckpoint(target, requestText(oldSize, proof), signal); } catch (error) {
      if (error !== signal.reason && typeof error?.code === 'string' && error.code.startsWith('ADD_CHECKPOINT_')) throw error;
      throw failure(signal.aborted ? 'WITNESS_ABORTED' : 'WITNESS_NETWORK');
    }
  }
  // The reported size only selects the proof. It is a claim of the witness.
  async function exchange(target) {
    const first = await send(target, 0n, []);
    if (first.status === 200) return first.body;
    const { latestSize } = first;
    if (latestSize === 0n) throw failure('WITNESS_SIZE_ZERO', { latestSize });
    if (latestSize > checkpoint.size) throw failure('WITNESS_AHEAD', { latestSize });
    const second = await send(target, latestSize, await proofFrom(latestSize));
    if (second.status === 200) return second.body;
    throw failure('WITNESS_CONFLICT', { latestSize: second.latestSize });
  }
  const outcome = ({ code, status, latestSize }) => ({ result: code, ...(status === undefined ? {} : { status }), ...(latestSize === undefined ? {} : { latestSize }) });
  async function ask(target, members) {
    let body;
    try { body = await exchange(target); } catch (error) {
      if (typeof error?.code !== 'string') throw error;
      for (const { report } of members) Object.assign(report, outcome(error));
      return;
    }
    const at = now();
    for (const record of members) {
      try {
        record.line = responseLine(body, checkpoint, record.key, { at, maxFutureSkew }).line;
      } catch (error) {
        if (typeof error?.code !== 'string') throw error;
        Object.assign(record.report, outcome(error));
      }
    }
  }
  const settled = await Promise.allSettled([...groups].map(([target, members]) => ask(target, members)));
  signal.removeEventListener('abort', stop);
  const broken = settled.find(({ status }) => status === 'rejected');
  if (broken) throw broken.reason;

  // The policy file gives no preference to a line. Its order is used here to make the
  // result independent of the order of arrival.
  let text = note, count = checkpoint.signatures.length, bytes = Buffer.byteLength(note);
  for (const { line, report } of records) {
    if (line === null) continue;
    const length = Buffer.byteLength(line);
    if (count === maxCheckpointSignatures || bytes + length > maxCheckpointBytes) { report.result = 'WITNESS_NO_SPACE'; continue; }
    text += line;
    count++;
    bytes += length;
    report.result = 'ADDED';
  }
  const verified = applyPolicy(text, policy, { at: now(), maxFutureSkew });
  return { note: text, quorumMet: verified !== null, verified, witnesses: records.map(({ report }) => report) };
}
