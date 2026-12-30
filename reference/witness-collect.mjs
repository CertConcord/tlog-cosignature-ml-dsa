// Asks the witnesses of a C2SP tlog-policy file to cosign one checkpoint and adds the
// lines that verify. The caller owns the tiles, the clock, the time limit and the
// decision to publish the result.
import { addCheckpointEndpoint, admitResponseKey, responseLine, sendAddCheckpoint } from './add-checkpoint-client.mjs';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { readThrowingClock } from './clock.mjs';
import { maxConsistencyProofHashes } from './consistency.mjs';
import { isAbortSignal } from './signal.mjs';
import { admittedPolicy, canCount, cheapestQuorum, countedKinds, quorumMet, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { consistencyProofFromTiles, requiredTiles } from './tlog-tiles.mjs';
import { maxCheckpointBytes, maxCheckpointSignatures, parseCheckpointEnvelope } from './transport.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
export const maxCollectAttempts = 16;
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

// Sends at most `attempts` requests to each submission URL of the policy. A witness can sign
// a smaller checkpoint between two of them, so it is asked again while the size that it
// reports grows and is not above the checkpoint (draft section 7). `clock` returns
// the current time in seconds, and within one call a value smaller than an earlier one is
// not used. `readTile(path)` returns the bytes of a hash tile of the checkpoint's tree.
// `signal` ends the wait: open witnesses are then recorded as aborted and the lines
// received so far are kept. With `keepLines`, `note` can be the result of an earlier call:
// its witness lines stay, and only the other witnesses are asked.
export async function collectWitnessLines(note, policy, { clock, maxFutureSkew = 30, attempts = 4, keepLines = false, readTile, signal } = {}) {
  const admitted = admittedPolicy(policy);
  requireValue(typeof clock === 'function' && typeof readTile === 'function' && isAbortSignal(signal) &&
    Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0 &&
    Number.isInteger(attempts) && attempts >= 2 && attempts <= maxCollectAttempts && typeof keepLines === 'boolean', 'WITNESS_COLLECT_SETTINGS');
  // A clock can be set back during the call. The largest time read so far is used, so a log
  // line that passed at the start passes at the end, and no received line is lost.
  let latest = 0;
  const now = () => {
    const at = readThrowingClock(clock);
    requireValue(Number.isSafeInteger(at) && at >= 0, 'WITNESS_COLLECT_CLOCK');
    latest = Math.max(latest, at);
    return latest;
  };
  const checkpoint = parseCheckpointEnvelope(note);
  // One name and key ID may occur once in a checkpoint, so a second line would spoil it.
  requireValue(keepLines || !admitted.witnesses.some(({ key }) => checkpoint.signatures.some(line =>
    line.name === key.name && line.keyID.equals(key.keyID))), 'WITNESS_COLLECT_LISTED_LINE');
  // Refuses a checkpoint that lacks a valid signature of a listed log, or has a bad line of
  // a listed witness.
  const started = now();
  applyPolicy(note, policy, { at: started, maxFutureSkew });
  const logLines = logSignatureStatus(checkpoint, admitted.logs.map(({ key }) => key), { at: started, maxFutureSkew }).lines;
  const requestText = (oldSize, proof) =>
    `old ${oldSize}\n${proof.map(hash => hash.toString('base64') + '\n').join('')}\n${checkpoint.body}\n${logLines.join('')}`;

  const records = admitted.witnesses.map(({ name, key, url }) => ({ name, key: admitResponseKey(key.name, key.publicKey), line: null, target: url === undefined ? null : witnessTarget(url),
    report: { name: Buffer.from(name, 'latin1'), keyName: key.name, keyIDHex: key.keyID.toString('hex'), result: url === undefined ? 'WITNESS_NO_URL' : 'WITNESS_URL' } }));
  const lines = note.slice(checkpoint.body.length + 1).split(/(?<=\n)/);
  for (const record of keepLines ? records : []) {
    const place = checkpoint.signatures.findIndex(({ name, keyID }) => name === record.key.name && keyID.equals(record.key.hint));
    if (place === -1) continue;
    // Verified like a received line, but a line with a time after the limit is no fault. It is
    // not counted yet, so its witness is asked, and a new line takes its place.
    const { timestamp } = responseLine(lines[place], checkpoint, record.key, { at: 0xffffffffffffffffn, maxFutureSkew: 0 });
    record.place = place;
    record.timestamp = timestamp;
    if (timestamp > BigInt(started) + BigInt(maxFutureSkew)) continue;
    record.target = null;
    record.report.result = 'KEPT';
  }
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
    let oldSize = 0n;
    for (let request = 0; request < attempts; request++) {
      const { status, body, latestSize } = await send(target, oldSize, oldSize === 0n ? [] : await proofFrom(oldSize));
      if (status === 200) return body;
      if (request === 0 && latestSize === 0n) throw failure('WITNESS_SIZE_ZERO', { latestSize });
      if (latestSize > checkpoint.size) throw failure('WITNESS_AHEAD', { latestSize });
      if (latestSize <= oldSize) throw failure('WITNESS_CONFLICT', { latestSize });
      oldSize = latestSize;
    }
    throw failure('WITNESS_CONFLICT', { latestSize: oldSize });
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
  const at = now(), limit = BigInt(at) + BigInt(maxFutureSkew);
  for (const { line, place, report } of records) {
    // Two lines of one key have the same length.
    if (line !== null && place !== undefined) { lines[place] = line; report.result = 'ADDED'; }
  }
  const received = records.filter(({ line, place }) => line !== null && place === undefined)
    .map(record => ({ record, name: record.name, length: Buffer.byteLength(record.line) }));
  // A line that can count takes space before one that cannot.
  const counting = new Set(admitted.witnesses.filter(witness => canCount(admitted, witness)).map(({ name }) => name));
  const ranked = [...received.filter(({ name }) => counting.has(name)), ...received.filter(({ name }) => !counting.has(name))];
  const freeLines = maxCheckpointSignatures - lines.length, freeBytes = maxCheckpointBytes - Buffer.byteLength(note);
  // The received lines that fit, those of `first` before the others. Null if `first` does not fit.
  const select = first => {
    const used = new Set();
    let count = 0, bytes = 0;
    for (const item of [...ranked.filter(({ name }) => first.includes(name)), ...ranked.filter(({ name }) => !first.includes(name))]) {
      if (count < freeLines && bytes + item.length <= freeBytes) { used.add(item); count++; bytes += item.length; }
      else if (first.includes(item.name)) return null;
    }
    return used;
  };
  let used = select([]);
  // The names of the witnesses whose line is in the checkpoint already and counts.
  const present = records.filter(({ line, place, timestamp }) => place !== undefined && (line !== null || timestamp <= limit)).map(({ name }) => name);
  if (used.size < received.length && !quorumMet(admitted, [...present, ...[...used].map(({ name }) => name)])) {
    // Lines that the quorum does not need must not take the space of those that it needs. Only
    // new lines need space. If the set with the fewest lines does not fit, the one with the
    // fewest bytes is tried.
    for (const linesFirst of [true, false]) {
      const costs = received.map(({ name, length }) => [name, linesFirst ? [1, length] : [length, 1]]);
      const first = cheapestQuorum(admitted, new Map([...present.map(name => [name, [0, 0]]), ...costs])), better = first && select(first);
      if (better) { used = better; break; }
    }
  }
  for (const item of received) {
    if (used.has(item)) lines.push(item.record.line);
    item.record.report.result = used.has(item) ? 'ADDED' : 'WITNESS_NO_SPACE';
  }
  const text = `${checkpoint.body}\n${lines.join('')}`;
  const verified = applyPolicy(text, policy, { at, maxFutureSkew });
  return { note: text, quorumMet: verified !== null, ...countedKinds(admitted), verified, witnesses: records.map(({ report }) => report) };
}
