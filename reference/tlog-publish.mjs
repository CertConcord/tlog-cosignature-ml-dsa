// Publishes the checkpoint that clients of a log read, so that it keeps its witness lines.
// The store and the clock belong to the caller. Nothing is signed here.
import { admittedPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { maxCheckpointBytes, maxCheckpointSignatures, parseCheckpointEnvelope } from './transport.mjs';

export const maxPublishAttempts = 16;
const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const sameLine = (a, b) => a.name === b.name && a.keyID.equals(b.keyID);
const textOf = ({ name, keyID, signature }) => `\u2014 ${name} ${Buffer.concat([keyID, signature]).toString('base64')}\n`;
const timeOf = ({ signature }) => signature.readBigUInt64BE(0);

function admitSettings(settings, store) {
  try {
    const { clock, maxFutureSkew = 30, attempts = 4 } = settings, { read, replace } = store;
    requireValue([clock, read, replace].every(value => typeof value === 'function') &&
      Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0 &&
      Number.isInteger(attempts) && attempts >= 1 && attempts <= maxPublishAttempts, 'TLOG_PUBLISH_SETTINGS');
    const now = () => {
      const at = clock();
      requireValue(Number.isSafeInteger(at) && at >= 0, 'TLOG_PUBLISH_CLOCK');
      return at;
    };
    return { now, maxFutureSkew, attempts, read: read.bind(store), replace: replace.bind(store) };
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

// Whether a verified note satisfies the policy now or will do so when time passes. The time
// of a witness line can be reached between the read and the write.
const everMet = (note, policy) => note.quorumMet ||
  readNote(note.text, policy, { at: Number.MAX_SAFE_INTEGER, maxFutureSkew: 0 }).quorumMet;

// Joins two verified notes of one tree. The log signature of an Ed25519 key covers the
// extension lines, so lines of the stored note other than witness lines are used only if
// both notes have the same text. The lines of unlisted keys are not verified. They come
// last, and are left out first if there is no space.
function merge(stored, next, { logs, witnesses }, { at, maxFutureSkew }) {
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
  let text = `${next.body}\n`, count = 0;
  for (const line of [...listed, ...own, ...others].map(textOf)) {
    if (count === maxCheckpointSignatures || Buffer.byteLength(text) + Buffer.byteLength(line) > maxCheckpointBytes) continue;
    text += line;
    count++;
  }
  return text;
}

// `store.read()` gives the checkpoint that clients read, or null. `store.replace(previous,
// next)` writes `next` if the stored text is still `previous`, or if there is none and
// `previous` is null. After a checkpoint that satisfies the policy is published, every
// later one satisfies it and has no smaller size. This needs one store and one policy for
// all writers and a clock that does not go back. It is not checked that a larger checkpoint
// is consistent with the stored one.
//
// The result describes the note that is stored at the end: `checkpoint` is its text and
// `quorumMet` its policy result. `published` is false if the stored note was kept because
// the new one is smaller, or because it has no quorum and the stored one has, or will have
// when the time of its lines is reached. A call can be repeated after any error.
export async function publishCheckpoint(note, policy, settings, store) {
  const admitted = admittedPolicy(policy);
  const { now, maxFutureSkew, attempts, read, replace } = admitSettings(settings, store);
  // A bad note does not reach the store.
  readNote(note, policy, { at: now(), maxFutureSkew });
  for (let attempt = 0; attempt < attempts; attempt++) {
    let previous;
    try { previous = await read(); } catch { throw failure('TLOG_PUBLISH_READ'); }
    requireValue(previous === null || typeof previous === 'string', 'TLOG_PUBLISH_READ');
    const time = { at: now(), maxFutureSkew };
    let next = readNote(note, policy, time);
    if (previous !== null) {
      let stored;
      try { stored = readNote(previous, policy, time); } catch { throw failure('TLOG_PUBLISH_STORED'); }
      requireValue(stored.origin === next.origin, 'TLOG_PUBLISH_ORIGIN');
      const kept = { checkpoint: previous, published: false, quorumMet: stored.quorumMet };
      if (next.size < stored.size) return kept;
      if (next.size === stored.size) {
        requireValue(next.root.equals(stored.root), 'TLOG_PUBLISH_ROOT');
        next = readNote(merge(stored, next, admitted, time), policy, time);
      }
      if (!next.quorumMet && everMet(stored, policy) && !(next.size === stored.size && everMet(next, policy))) return kept;
      if (next.text === previous) return { ...kept, published: true };
    }
    let replaced;
    try { replaced = await replace(previous, next.text); } catch { throw failure('TLOG_PUBLISH_STORE'); }
    requireValue(typeof replaced === 'boolean', 'TLOG_PUBLISH_STORE');
    if (replaced) return { checkpoint: next.text, published: true, quorumMet: next.quorumMet };
  }
  throw failure('TLOG_PUBLISH_BUSY');
}
