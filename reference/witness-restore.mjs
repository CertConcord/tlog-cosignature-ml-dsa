// Compares the stored record of a witness with checkpoints that the witness has cosigned,
// after its state store was restored. Nothing here signs or writes.
import { types as utilTypes } from 'node:util';
import { admitPreviousKey, ed25519KeyID } from './add-checkpoint.mjs';
import { readRecord } from './add-checkpoint-commit.mjs';
import { copyOwnSlots } from './array-slots.mjs';
import { isBrokenEmptyTree, lineVerifies } from './checkpoint-follow.mjs';
import { admitMlDsa87PublicKey, mlDsa87KeyID } from './extension.mjs';
import { snapshotLogKeys } from './log-keys.mjs';
import { syncValue } from './sync-value.mjs';
import { consistencyProofFromTiles, requiredTiles } from './tlog-tiles.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';

export const maxWitnessRestoreNotes = 64;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };

// The settings are those of `commitAddCheckpoint`. Of `previousKey` only `publicKey` is used.
function admitSettings(notes, settings, store) {
  try {
    requireValue(!utilTypes.isProxy(notes) && Array.isArray(notes), 'WITNESS_RESTORE_SETTINGS');
    const count = notes.length;
    requireValue(count >= 1 && count <= maxWitnessRestoreNotes && typeof settings.logKeys === 'function', 'WITNESS_RESTORE_SETTINGS');
    const { name, publicKey, previousKey, logKeys } = settings, current = admitMlDsa87PublicKey(publicKey);
    const keys = [{ name, algorithm: 'ml-dsa-87', publicKey: current, keyID: mlDsa87KeyID(name, current) }];
    if (previousKey !== undefined) {
      const previous = admitPreviousKey(name, current, { publicKey: previousKey.publicKey, sign: () => {} });
      keys.push({ name, algorithm: previous.publicKey.asymmetricKeyType, publicKey: previous.publicKey, keyID: previous.keyID });
    }
    return { texts: copyOwnSlots(notes, count, 'WITNESS_RESTORE_SETTINGS'), keys, logKeys, readTile: store.readTile.bind(store) };
  } catch { throw failure('WITNESS_RESTORE_SETTINGS'); }
}

// The lines of `keys` that verify, in the order of the keys.
const validLines = (checkpoint, keys) => keys.flatMap(key => checkpoint.signatures.filter(({ name, keyID, signature }) =>
  name === key.name && keyID.equals(key.keyID) && lineVerifies(checkpoint, signature, key)));

// A valid line of this witness makes the note its statement, whatever the time, the log
// lines and the lines of other witnesses are.
function readNote(text, note, keys) {
  try {
    const checkpoint = parseMonitorCheckpointEnvelope(text), own = validLines(checkpoint, keys);
    requireValue(own.length > 0, 'MONITOR_WITNESS_SIGNATURE');
    const { origin, size, root } = checkpoint;
    const timestamp = own.map(({ signature }) => signature.readBigUInt64BE(0)).reduce((a, b) => b > a ? b : a);
    return { note, text, checkpoint, own, origin, size, root: Buffer.from(root), timestamp };
  } catch (error) { throw failure('WITNESS_RESTORE_NOTE', { note, fault: error.code }); }
}

function admitLogKeys(logKeys, origin) {
  let given;
  try {
    given = syncValue(logKeys(origin));
    if (given === null) return null;
    return snapshotLogKeys(given, 'WITNESS_RESTORE_SETTINGS')
      .map(key => ({ ...key, keyID: key.keyID ?? ed25519KeyID(key.name, key.publicKey) }));
  } catch { throw failure('WITNESS_RESTORE_SETTINGS'); }
}

// The monitor checkpoint of a note: its valid log lines and the lines of this witness. An
// ML-DSA log line does not cover extension lines, so a monitor does not accept it there. A
// key that `logKeys` gives twice still gives one line.
function monitorNote({ checkpoint, own }, logKeys) {
  const hasExtensions = checkpoint.body.split('\n').length > 4;
  const logs = validLines(checkpoint, logKeys.filter(({ algorithm }) => algorithm === 'ed25519' || !hasExtensions));
  if (logs.length === 0) return null;
  return `${checkpoint.body}\n${[...new Set([...logs, ...own])].map(({ name, keyID, signature }) =>
    `\u2014 ${name} ${Buffer.concat([keyID, signature]).toString('base64')}\n`).join('')}`;
}

// `record` is that of `commitAddCheckpoint` for one log, or null. `notes` are checkpoints of
// this log with a line of this witness. `store.readTile(path)` gives a hash tile of the log,
// or null. Every tree must be a prefix of the largest one:
// CURRENT       the record contains all the given checkpoints and is not earlier than them;
// BEHIND        a checkpoint is larger or later, and `next` is the record to store;
// INCONSISTENT  `conflicts` names what contradicts another tree. The witness must not sign
//               again. If some of it is found without tiles, no tile is read and the rest is
//               not compared.
// The call cannot see a cosigned checkpoint that is not in `notes`.
export async function checkWitnessState(record, notes, settings, store) {
  const { texts, keys, logKeys, readTile } = admitSettings(notes, settings, store);
  const signed = texts.map((text, note) => readNote(text, note, keys));
  const { origin } = signed[0];
  for (const { note, origin: other } of signed) requireValue(other === origin, 'WITNESS_RESTORE_ORIGIN', { note });
  const logs = admitLogKeys(logKeys, origin);
  requireValue(logs !== null, 'WITNESS_RESTORE_ORIGIN', { note: 0 });
  let stored;
  try { stored = await readRecord(() => record, origin); } catch { throw failure('WITNESS_RESTORE_RECORD'); }

  // Of equal sizes a note comes before the record, and a later line before an earlier one.
  const trees = stored === null ? signed : [...signed, { note: null, ...stored }];
  const firstOf = new Map();
  for (const tree of trees) {
    const first = firstOf.get(tree.size);
    if (first === undefined || tree.note !== null && tree.timestamp > first.timestamp) firstOf.set(tree.size, tree);
  }
  const largest = [...firstOf.values()].reduce((a, b) => b.size > a.size ? b : a);
  const conflicts = [];
  const conflict = (tree, other, computedRoot, proof) => {
    // Only two cosigned notes are evidence that others can check.
    const evidence = tree.note === null || other.note === null || tree === other ? null
      : { storedNote: tree.text, receivedNote: other.text, computedRoot, proof };
    conflicts.push({ note: tree.note, evidence });
  };
  // Two roots of one size, of the largest or of a smaller one, or a root of size zero that is
  // not the hash of the empty tree, need no tile. The tiles can be missing in that case, so
  // this comes first.
  for (const tree of trees) {
    const other = isBrokenEmptyTree(tree) ? largest : firstOf.get(tree.size);
    if (isBrokenEmptyTree(tree) || !tree.root.equals(other.root)) conflict(tree, other, null, []);
  }
  // A fault of a tile must not hide a conflict of another tree, so all trees are compared first.
  // A read that failed is not repeated for the next tree.
  const known = new Map(), failed = new Map();
  let fault = null;
  if (conflicts.length === 0) for (const tree of trees) {
    if (tree.size === 0n || tree.size === largest.size) continue;
    try {
      const found = new Map();
      for (const { path } of requiredTiles(largest.size, 0n, tree.size)) {
        if (failed.has(path)) throw failed.get(path);
        if (!known.has(path)) try { known.set(path, await readTile(path)); } catch {
          failed.set(path, failure('WITNESS_RESTORE_READ', { path }));
          throw failed.get(path);
        }
        if (known.get(path) !== null) found.set(path, known.get(path));
      }
      const { oldRoot, proof } = consistencyProofFromTiles(largest, tree.size, found);
      if (!oldRoot.equals(tree.root)) conflict(tree, largest, oldRoot, proof);
    } catch (error) { fault ??= error; }
  }
  const { size, root, note } = largest;
  const answer = (result, next = null) => ({ result, largest: { size, root: Buffer.from(root), note }, next, conflicts });
  if (conflicts.length > 0) return answer('INCONSISTENT');
  if (fault) throw fault;

  // The time of a witness must not go back either, also if a smaller tree has the latest one.
  const timestamp = trees.reduce((a, b) => b.timestamp > a ? b.timestamp : a, 0n);
  if (stored !== null && stored.size === size && stored.timestamp === timestamp) return answer('CURRENT');
  // Of the checkpoints of this tree, the latest one that a monitor accepts.
  const served = signed.filter(tree => tree.size === size).sort((a, b) => a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0)
    .map(tree => monitorNote(tree, logs)).find(text => text !== null) ?? null;
  return answer('BEHIND', { origin, size, root: Buffer.from(root), timestamp, monitorNote: served });
}
