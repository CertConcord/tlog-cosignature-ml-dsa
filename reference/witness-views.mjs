// Fetches the checkpoint that each witness of a tlog-policy file serves to monitors and
// compares all of them with the stored checkpoint and with each other. The caller
// supplies the monitoring prefixes and the hash tiles. Nothing is stored or reported.
import { types as utilTypes } from 'node:util';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { computeSmallerRoot, isBrokenEmptyTree, policyResult, readSigned } from './checkpoint-follow.mjs';
import { readClock } from './clock.mjs';
import { checkWitnessLine, fetchMonitorNote, monitorEndpoint } from './monitor-client.mjs';
import { isAbortSignal } from './signal.mjs';
import { admittedPolicy, countedKinds } from './tlog-policy.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';

const mapEntries = Map.prototype.entries;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const seconds = value => Number.isSafeInteger(value) && value >= 0;

// Witness name to monitoring prefix. The URL in a policy is the submission prefix.
function admitPrefixes(prefixes, witnesses, origin) {
  requireValue(!utilTypes.isProxy(prefixes) && utilTypes.isMap(prefixes), 'WITNESS_VIEWS_SETTINGS');
  const targets = new Map();
  for (const [name, prefix] of Reflect.apply(mapEntries, prefixes, [])) {
    const bytes = typeof name === 'string' ? Buffer.from(name, 'utf8')
      : utilTypes.isUint8Array(name) && Buffer.isBuffer(name) ? Buffer.from(new Uint8Array(name)) : null;
    const witness = bytes && witnesses.find(item => Buffer.compare(Buffer.from(item.name, 'latin1'), bytes) === 0);
    requireValue(witness && !targets.has(witness.name), 'WITNESS_VIEWS_SETTINGS');
    targets.set(witness.name, monitorEndpoint(prefix, origin));
  }
  requireValue(targets.size > 0, 'WITNESS_VIEWS_SETTINGS');
  return targets;
}

export async function compareWitnessViews(storedNote, policy, { prefixes, clock, maxFutureSkew = 30, maxAge, readTile, signal, compareSignal } = {}) {
  const admitted = admittedPolicy(policy);
  requireValue(typeof clock === 'function' && typeof readTile === 'function' && isAbortSignal(signal) &&
    (compareSignal === undefined || isAbortSignal(compareSignal)) && seconds(maxFutureSkew) && (maxAge === undefined || seconds(maxAge)), 'WITNESS_VIEWS_SETTINGS');
  const now = () => {
    const at = readClock(clock);
    requireValue(seconds(at), 'WITNESS_VIEWS_CLOCK');
    return at;
  };
  const stored = { source: null, note: storedNote, ...readSigned(storedNote, admitted, 'stored') };
  const { origin } = stored;
  const targets = admitPrefixes(prefixes, admitted.witnesses, origin);
  const logKeys = admitted.logs.map(({ key }) => key).filter(({ name }) => name === origin);

  // One request for each address, whatever the number of witnesses there.
  const requests = new Map();
  let clockFault = null;
  const request = target => {
    if (!requests.has(target)) requests.set(target, fetchMonitorNote(target, signal).then(note => {
      // The comparison needs no time, so a fault of the clock must not hide a fork.
      try { return { note, at: now() }; } catch (fault) { clockFault ??= fault; return { note, at: null }; }
    }, error => {
      // A body that ends early is a network failure. A status, or a body over the limit or
      // not UTF-8, is an answer.
      if (error !== signal.reason && (error?.code === 'MONITOR_HTTP_STATUS' ||
          (error?.code === 'MONITOR_RESPONSE' && String(error.cause).startsWith('MONITOR_')))) throw error;
      throw failure(signal.aborted ? 'WITNESS_ABORTED' : 'WITNESS_NETWORK');
    }));
    return requests.get(target);
  };
  const records = await Promise.all(admitted.witnesses.map(async ({ name, key }) => {
    const source = Buffer.from(name, 'latin1');
    const report = { name: source, keyName: key.name, keyIDHex: key.keyID.toString('hex'), result: 'WITNESS_NO_PREFIX' };
    if (!targets.has(name)) return { report };
    let view = null;
    try {
      const { note, at } = await request(targets.get(name));
      if (note === null) throw failure('WITNESS_NO_CHECKPOINT');
      let checkpoint;
      try { checkpoint = parseMonitorCheckpointEnvelope(note); } catch { throw failure('MONITOR_RESPONSE'); }
      if (checkpoint.origin !== origin) throw failure('MONITOR_ORIGIN');
      // A log signature alone lets the view take part. The checks below decide only
      // whether the view shows what this witness holds now.
      try { view = { source, note, ...readSigned(note, admitted, 'received') }; } catch { throw failure('MONITOR_LOG_SIGNATURE'); }
      Object.assign(report, { size: view.size, root: Buffer.from(view.root) });
      if (at === null) throw clockFault;
      if (logSignatureStatus(checkpoint, logKeys, { at, maxFutureSkew }).status !== 'verified') throw failure('MONITOR_LOG_SIGNATURE');
      checkWitnessLine(checkpoint, key, { at, maxFutureSkew, maxAge });
      report.result = 'VALID';
    } catch (error) {
      if (typeof error?.code !== 'string') throw error;
      Object.assign(report, { result: error.code, ...(error.status === undefined ? {} : { status: error.status }) });
    }
    return { report, view };
  }));

  // Checkpoints with the same size and root are one here. The first source stands for them.
  const seen = [stored, ...records.map(({ view }) => view).filter(Boolean)], distinct = [];
  for (const item of seen) if (!distinct.some(({ size, root }) => size === item.size && root.equals(item.root))) distinct.push(item);
  const evidence = [], unverified = new Map();
  const fork = (first, second, computedRoot = null, proof = []) => evidence.push({ sources: [first.source, second.source],
    evidence: { storedNote: first.note, receivedNote: second.note, computedRoot, proof } });

  // What the signed sizes and roots show without a tile.
  for (const item of distinct.filter(isBrokenEmptyTree)) {
    const other = seen.find(candidate => candidate !== item);
    if (other) fork(item, other);
  }
  const bySize = new Map();
  for (const item of distinct) if (item.size > 0n) bySize.set(item.size, [...bySize.get(item.size) ?? [], item]);
  const groups = [...bySize].sort(([a], [b]) => a < b ? -1 : 1).map(([, items]) => items);
  for (const [first, ...others] of groups) for (const other of others) fork(first, other);

  // Two trees of a fork can have different tiles at one path, so tiles are kept for each
  // checkpoint. A failed read is kept too.
  const reads = new Map(distinct.map(item => [item, new Map()]));
  const readFor = item => path => {
    const files = reads.get(item);
    if (!files.has(path)) files.set(path, (async () => readTile(path, Object.freeze({ source: item.source && Buffer.from(item.source), size: item.size, root: Buffer.from(item.root) })))());
    return files.get(path);
  };
  // Each checkpoint is compared with the next larger size that has a checkpoint whose
  // tiles verify. If each is a prefix of the next, each is a prefix of every larger one.
  // With wrong tiles all pairs are compared, so other work gets a turn after each pair. The
  // signal of the requests does not end the comparison: a witness that does not answer could
  // otherwise hide a fork between the others.
  comparison: for (const [index, group] of groups.entries()) for (const smaller of group)
    for (const larger of groups.slice(index + 1)) {
      let verified = false;
      for (const item of larger) {
        if (compareSignal?.aborted) {
          const order = groups.flat();
          for (const left of order.slice(order.indexOf(smaller)))
            if (!unverified.has(left)) unverified.set(left, { source: left.source, size: left.size, code: 'WITNESS_ABORTED' });
          break comparison;
        }
        try {
          const { oldRoot, proof } = await computeSmallerRoot(smaller, item, readFor(item));
          verified = true;
          if (!oldRoot.equals(smaller.root)) fork(smaller, item, oldRoot, proof);
        } catch (error) {
          if (typeof error?.code !== 'string') throw error;
          if (!unverified.has(item)) unverified.set(item, { source: item.source, size: item.size, code: error.code, ...(error.path === undefined ? {} : { path: error.path }) });
        }
        await new Promise(resolve => setImmediate(resolve));
      }
      if (verified) break;
    }

  if (clockFault && evidence.length === 0) throw clockFault;
  const complete = unverified.size === 0 && records.every(({ report }) => ['VALID', 'WITNESS_NO_PREFIX'].includes(report.result));
  const result = evidence.length > 0 ? 'INCONSISTENT' : complete ? 'CONSISTENT' : 'INCOMPLETE';
  let newest = null;
  if (result === 'CONSISTENT') {
    const { source, note, size, root } = distinct.reduce((a, b) => b.size > a.size ? b : a);
    newest = { source, note, size, root: Buffer.from(root), policy: policyResult(note, policy, { at: now(), maxFutureSkew, ...(source === null ? {} : { maxAge }) }), ...countedKinds(admitted) };
  }
  return { result, witnesses: records.map(({ report }) => report), evidence, unverified: [...unverified.values()], newest };
}
