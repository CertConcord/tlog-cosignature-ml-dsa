// Compares the stored state of a tiled log with checkpoints that the log has signed, after
// the state store was restored. Nothing here signs or writes.
import { types as utilTypes } from 'node:util';
import { copyOwnSlots } from './array-slots.mjs';
import { isBrokenEmptyTree, readSigned } from './checkpoint-follow.mjs';
import { readState } from './tlog-commit.mjs';
import { admittedPolicy } from './tlog-policy.mjs';
import { appendEntries, consistencyProofFromTiles, requiredAppendFiles, requiredTiles } from './tlog-tiles.mjs';

export const maxRestoreNotes = 64;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };

function admitSettings(notes, store) {
  try {
    requireValue(!utilTypes.isProxy(notes) && Array.isArray(notes), 'TLOG_RESTORE_SETTINGS');
    const count = notes.length;
    requireValue(count >= 1 && count <= maxRestoreNotes, 'TLOG_RESTORE_SETTINGS');
    return { texts: copyOwnSlots(notes, count, 'TLOG_RESTORE_SETTINGS'), readFile: store.readFile.bind(store) };
  } catch { throw failure('TLOG_RESTORE_SETTINGS'); }
}

// One faulty note fails the call. The error names its place in `notes` and the fault.
function readNotes(texts, admitted) {
  const signed = texts.map((text, note) => {
    try { return { note, text, ...readSigned(text, admitted) }; } catch (error) { throw failure('TLOG_RESTORE_NOTE', { note, fault: error.code }); }
  });
  for (const { note, origin } of signed) requireValue(origin === signed[0].origin, 'TLOG_RESTORE_ORIGIN', { note });
  return signed;
}

// `state` is that of `commitAppend`, or null. `notes` are checkpoints that the log signed:
// the published one and those that witnesses serve. `store.readFile(path)` gives the bytes at
// a public path, or null. Every tree must be a prefix of the largest one:
// CURRENT       the state contains all the given checkpoints;
// BEHIND        a checkpoint is larger, and `next` is the state to store in place of `state`;
// INCONSISTENT  `conflicts` names what contradicts another tree. The log must not sign again.
//               If some of it is found without files, no file is read and the rest is not
//               compared.
// The call cannot see a signed checkpoint that is not in `notes`.
export async function checkLogState(state, notes, policy, store) {
  const { texts, readFile } = admitSettings(notes, store), admitted = admittedPolicy(policy);
  let stored;
  try { stored = await readState(() => state); } catch { throw failure('TLOG_RESTORE_STATE'); }
  const signed = readNotes(texts, admitted);

  // Of equal sizes the first note comes first, and a note before the state.
  const own = { note: null, size: stored.size, root: stored.root }, trees = [...signed, own], firstOf = new Map();
  for (const tree of trees) if (!firstOf.has(tree.size)) firstOf.set(tree.size, tree);
  const largest = [...firstOf.values()].reduce((a, b) => b.size > a.size ? b : a);
  const isLargest = ({ size, root }) => size === largest.size && root.equals(largest.root);
  // The files of the state can be missing at their public paths. They are of its tree only.
  const pending = new Map(isLargest(own) ? stored.files.map(({ path, bytes }) => [path, bytes]) : []);
  const known = new Map(), failed = new Map();
  const readFiles = async files => {
    const found = new Map();
    for (const { path } of files) {
      if (!known.has(path)) {
        // A read that failed is not repeated for the next tree.
        if (failed.has(path)) throw failed.get(path);
        let bytes = pending.get(path);
        if (bytes === undefined) try { bytes = await readFile(path); } catch {
          failed.set(path, failure('TLOG_RESTORE_READ', { path }));
          throw failed.get(path);
        }
        known.set(path, bytes);
      }
      if (known.get(path) !== null) found.set(path, known.get(path));
    }
    return found;
  };

  const conflicts = [];
  const conflict = (tree, other, computedRoot, proof) => {
    // Only two signed notes are evidence that others can check.
    const evidence = tree.note === null || other.note === null || tree === other ? null
      : { storedNote: tree.text, receivedNote: other.text, computedRoot, proof };
    conflicts.push({ note: tree.note, evidence });
  };
  // Two roots of one size, of the largest or of a smaller one, or a root of size zero that is
  // not the hash of the empty tree, need no file. The files can be damaged in that case, so
  // this comes first.
  for (const tree of trees) {
    const other = isBrokenEmptyTree(tree) ? largest : firstOf.get(tree.size);
    if (isBrokenEmptyTree(tree) || !tree.root.equals(other.root)) conflict(tree, other, null, []);
  }
  // A fault of a file must not hide a conflict of another tree, so all trees are compared first.
  let fault = null;
  if (conflicts.length === 0) for (const tree of trees) {
    if (tree.size === 0n || tree.size === largest.size) continue;
    try {
      const files = await readFiles(requiredTiles(largest.size, 0n, tree.size));
      const { oldRoot, proof } = consistencyProofFromTiles(largest, tree.size, files);
      if (!oldRoot.equals(tree.root)) conflict(tree, largest, oldRoot, proof);
    } catch (error) { fault ??= error; }
  }
  const { size, root, note } = largest, tree = { size, root: Buffer.from(root) };
  const answer = (result, next = null) => ({ result, largest: { ...tree, note }, next, conflicts });
  if (conflicts.length > 0) return answer('INCONSISTENT');
  if (fault) throw fault;
  if (stored.size === size) return answer('CURRENT');

  // An append continues the partial files of this size, so they must be there.
  const { tiles, bundles } = requiredAppendFiles(size);
  appendEntries(tree, [], await readFiles([...tiles, ...bundles]));
  return answer('BEHIND', { size, root: Buffer.from(root), files: [] });
}
