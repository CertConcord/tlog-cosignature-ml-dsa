// Publishes the checkpoint that clients of a log read, so that it keeps its witness lines.
// The store and the clock belong to the caller. Nothing is signed here.
import { types as utilTypes } from 'node:util';
import { computeSmallerRoot } from './checkpoint-follow.mjs';
import { readClock } from './clock.mjs';
import { admittedPolicy, canCount, countedKinds, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { copyBytes, parseTilePath } from './tlog-tiles.mjs';
import { maxCheckpointBytes, maxCheckpointSignatures, parseCheckpointEnvelope } from './transport.mjs';

export const maxPublishAttempts = 16;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const sameLine = (a, b) => a.name === b.name && a.keyID.equals(b.keyID);
const textOf = ({ name, keyID, signature }) => `\u2014 ${name} ${Buffer.concat([keyID, signature]).toString('base64')}\n`;
const timeOf = ({ signature }) => signature.readBigUInt64BE(0);

function admitSettings(settings, store) {
  try {
    const { clock, maxFutureSkew = 30, attempts = 4, readTile, largerTreeNotCompared } = settings;
    // The choice is checked before anything of the store is read.
    requireValue((largerTreeNotCompared === undefined || typeof largerTreeNotCompared === 'boolean') &&
      (readTile === undefined ? largerTreeNotCompared === true : typeof readTile === 'function' && largerTreeNotCompared !== true), 'TLOG_PUBLISH_SETTINGS');
    const { read, replace } = store;
    requireValue([clock, read, replace].every(value => typeof value === 'function') &&
      Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0 &&
      Number.isInteger(attempts) && attempts >= 1 && attempts <= maxPublishAttempts, 'TLOG_PUBLISH_SETTINGS');
    const now = () => {
      const at = readClock(clock);
      requireValue(Number.isSafeInteger(at) && at >= 0, 'TLOG_PUBLISH_CLOCK');
      return at;
    };
    return { now, maxFutureSkew, attempts, readTile, read: read.bind(store), replace: replace.bind(store) };
  } catch { throw failure('TLOG_PUBLISH_SETTINGS'); }
}

// Verifies the lines of all listed keys. A quorum that is not met is a result.
function readNote(text, policy, time) {
  const checkpoint = parseCheckpointEnvelope(text);
  try { verifyCheckpointPolicy(text, policy, time); } catch (error) {
    if (error.code !== 'TLOG_POLICY_QUORUM_NOT_MET') throw error;
    return { ...checkpoint, text, quorumMet: false };
  }
  return { ...checkpoint, text, quorumMet: true };
}

function fork(storedNote, receivedNote, computedRoot, proof) {
  return failure('TLOG_PUBLISH_FORK', { evidence: { storedNote, receivedNote, computedRoot, proof } });
}

function readStored(text, next, policy, time) {
  let stored;
  try { stored = readNote(text, policy, time); } catch (error) {
    if (error.code !== 'TLOG_POLICY_EMPTY_ROOT') throw failure('TLOG_PUBLISH_STORED');
    requireValue(parseCheckpointEnvelope(text).origin === next.origin, 'TLOG_PUBLISH_ORIGIN');
    // A given checkpoint of size zero has the empty root, so this one has another root.
    requireValue(next.size > 0n, 'TLOG_PUBLISH_ROOT');
    throw fork(text, next.text, null, []);
  }
  requireValue(stored.origin === next.origin, 'TLOG_PUBLISH_ORIGIN');
  return stored;
}

// The first limit, `at` plus `maxFutureSkew`, at which a verified note satisfies the policy, or null
// if it never does. A quorum that is met now gives zero. Another one is met when the time of a
// witness line is reached, which can be between the read and the write. The clock gives no time
// after 2^53 - 1.
function quorumFrom(note, policy, { at, maxFutureSkew }) {
  if (note.quorumMet) return 0n;
  const skew = BigInt(maxFutureSkew), limit = BigInt(at) + skew, last = BigInt(Number.MAX_SAFE_INTEGER) + skew;
  const admitted = admittedPolicy(policy);
  const times = admitted.witnesses.filter(witness => canCount(admitted, witness)).map(({ key }) => note.signatures.find(line => sameLine(line, key)))
    .filter(Boolean).map(timeOf).filter(time => time > limit && time <= last);
  return [...new Set(times)].sort((a, b) => a < b ? -1 : 1).find(time => readNote(note.text, policy, { at: Number(time - skew), maxFutureSkew }).quorumMet) ?? null;
}

// The first of these verified notes that satisfies the policy at the earliest time. If none ever
// does, the first one.
function earliest(notes, policy, time) {
  let best = notes[0], from = null;
  for (const item of notes) {
    const start = quorumFrom(item, policy, time);
    if (start !== null && (from === null || start < from)) [best, from] = [item, start];
  }
  return best;
}

// Joins two verified notes of one tree. The log signature of an Ed25519 key covers the
// extension lines, so lines of the stored note other than witness lines are used only if
// both notes have the same text. The lines of unlisted keys are not verified. They come
// last, and are left out first if there is no space.
function merge(stored, next, admitted, { at, maxFutureSkew }) {
  const { logs, witnesses } = admitted;
  const limit = BigInt(at) + BigInt(maxFutureSkew), sameText = stored.body === next.body;
  const find = (note, key) => note.signatures.find(line => sameLine(line, key));
  // The later line of one key. A witness line after the limit is valid but not counted, so
  // it must not take the place of one that is counted.
  const later = (old, line) => {
    if (!old || !line) return old ?? line;
    const early = timeOf(old) <= timeOf(line) ? old : line, late = early === old ? line : old;
    return timeOf(old) === timeOf(line) ? old : timeOf(late) > limit ? early : late;
  };
  const listed = [
    ...logs.map(({ key }) => {
      const old = sameText ? find(stored, key) : undefined, line = find(next, key);
      return key.algorithm === 'ed25519' ? line ?? old : later(old, line);
    }),
    ...witnesses.map(({ key }) => later(find(stored, key), find(next, key))),
  ].filter(Boolean);
  const keys = [...logs, ...witnesses].map(({ key }) => key);
  const unlisted = note => note.signatures.filter(line => !keys.some(key => sameLine(line, key)));
  const own = unlisted(next), others = sameText ? unlisted(stored).filter(line => !own.some(item => sameLine(item, line))) : [];
  // Where space is short, a witness line that cannot count yields to one that can. The order
  // of the lines that are kept does not depend on this.
  const extra = new Set(witnesses.filter(witness => !canCount(admitted, witness)).map(({ key }) => later(find(stored, key), find(next, key))).filter(Boolean));
  const lines = [...listed, ...own, ...others], kept = new Set();
  let bytes = Buffer.byteLength(`${next.body}\n`);
  for (const line of [...listed.filter(item => !extra.has(item)), ...listed.filter(item => extra.has(item)), ...own, ...others]) {
    const length = Buffer.byteLength(textOf(line));
    if (kept.size === maxCheckpointSignatures || bytes + length > maxCheckpointBytes) continue;
    kept.add(line);
    bytes += length;
  }
  return `${next.body}\n${lines.filter(line => kept.has(line)).map(textOf).join('')}`;
}

// Fails if the larger checkpoint is not consistent with the stored one. A tile that does not
// fit the root of the larger checkpoint shows nothing about the stored one. Returns whether
// tiles were read.
async function requireConsistent(stored, next, readTile) {
  if (stored.size === 0n) return false;
  // One tile after the other, each copied at once, so the caller can use one buffer for all.
  let last = Promise.resolve();
  // `copyBytes` returns null for a value that is not a tile of this length, also for a Proxy,
  // and runs no code of the value. The check of the tiles then names the path.
  const readCopy = path => last = last.then(async () => {
    const length = 32 * parseTilePath(path).width, given = readTile(path);
    return copyBytes(utilTypes.isProxy(given) || utilTypes.isUint8Array(given) ? given : await given, length);
  });
  let computed;
  try { computed = await computeSmallerRoot(stored, next, readCopy); } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    const { code, path } = error;
    throw failure('TLOG_PUBLISH_TILE', { ...(code === 'CHECKPOINT_FOLLOW_TILE' ? {} : { fault: code }), ...(path === undefined ? {} : { path }) });
  }
  if (!computed.oldRoot.equals(stored.root)) throw fork(stored.text, next.text, computed.oldRoot, computed.proof);
  return true;
}

// `store.read()` gives the checkpoint that clients read, or null. `store.replace(previous,
// next)` writes `next` if the stored text is still `previous`, or if there is none and
// `previous` is null. After a checkpoint that satisfies the policy is published, every
// later one satisfies it and has no smaller size. This needs one store, one policy and
// one `maxFutureSkew` for all writers and a clock that does not go back. The caller must give
// either `readTile` or `largerTreeNotCompared: true`.
//
// The result describes the note that is stored at the end: `checkpoint` is its text and
// `quorumMet` its policy result. `published` is false if the stored note was kept because
// the new one is smaller, or because it has no quorum and the stored one has, or will have
// when the time of its lines is reached. If the lines of two notes of one size do not fit into
// one note, the stored one is also kept when it has its quorum before the joined one and not after
// the new one, or when the joined one has no log line that counts and the new one has its quorum
// no earlier. `comparedWithStored` reports a successful tile comparison with the stored tree
// of the final attempt, including a comparison reused from an earlier attempt. A call can
// be repeated after any error.
export async function publishCheckpoint(note, policy, settings, store) {
  const admitted = admittedPolicy(policy);
  const { now, maxFutureSkew, attempts, readTile, read, replace } = admitSettings(settings, store);
  // A bad note does not reach the store.
  readNote(note, policy, { at: now(), maxFutureSkew });
  let compared = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    let previous;
    try { previous = await read(); } catch { throw failure('TLOG_PUBLISH_READ'); }
    requireValue(previous === null || typeof previous === 'string', 'TLOG_PUBLISH_READ');
    const time = { at: now(), maxFutureSkew };
    let next = readNote(note, policy, time);
    let comparedWithStored = false;
    if (previous !== null) {
      let stored = readStored(previous, next, policy, time);
      const kept = { checkpoint: previous, published: false, quorumMet: stored.quorumMet, comparedWithStored: false, ...countedKinds(admitted) };
      if (next.size < stored.size) return kept;
      if (next.size === stored.size) {
        requireValue(next.root.equals(stored.root), 'TLOG_PUBLISH_ROOT');
        // The joined note can lose lines to the limits of a note, also the only log line that counts.
        // One of the two others is used if it satisfies the policy at an earlier time.
        let joined = null;
        try { joined = readNote(merge(stored, next, admitted, time), policy, time); } catch (error) {
          if (error.code !== 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED') throw error;
        }
        next = joined?.quorumMet ? joined : earliest([joined, stored, next].filter(Boolean), policy, time);
        if (next === stored) return kept;
      } else if (!next.quorumMet && quorumFrom(stored, policy, time) !== null) return kept; // It has a quorum now or later.
      if (next.text === previous) return { ...kept, published: true };
      if (readTile && next.size > stored.size) {
        if (compared?.size === stored.size && compared.root.equals(stored.root)) {
          comparedWithStored = stored.size !== 0n;
        } else {
          comparedWithStored = await requireConsistent(stored, next, readTile);
          if (comparedWithStored) {
            // The reads can take long, and the result describes the time of the write.
            const later = { at: now(), maxFutureSkew };
            next = readNote(note, policy, later);
            stored = readStored(previous, next, policy, later);
            if (!next.quorumMet && quorumFrom(stored, policy, later) !== null) return { ...kept, quorumMet: stored.quorumMet, comparedWithStored };
          }
          compared = stored;
        }
      }
    }
    let replaced;
    try { replaced = await replace(previous, next.text); } catch { throw failure('TLOG_PUBLISH_STORE'); }
    requireValue(typeof replaced === 'boolean', 'TLOG_PUBLISH_STORE');
    if (replaced) return { checkpoint: next.text, published: true, quorumMet: next.quorumMet, comparedWithStored, ...countedKinds(admitted) };
  }
  throw failure('TLOG_PUBLISH_BUSY');
}
