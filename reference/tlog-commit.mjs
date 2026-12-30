// Appends entries to a tiled log whose state and files are in an asynchronous store, and
// signs the checkpoint of the new size with the ML-DSA-87 key of the log, and with the old
// one while the log changes its key. The new state is
// stored in one step with its new files. The public files are written after that step and
// the checkpoint is signed after the last file.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { cosignatureLine } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { readClock } from './clock.mjs';
import { admitMlDsa87PublicKey, subtreeInput, verifyCosignature } from './extension.mjs';
import { admitEntries, appendEntries, checkStoredFiles, consistencyProofFromTiles, copyBytes, ownEntriesFromTiles, parseEntriesPath, parseTilePath, requiredAppendFiles, requiredEntryFiles, requiredTiles } from './tlog-tiles.mjs';

export const maxAppendAttempts = 16;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };
const emptyRoot = createHash('sha256').digest();
const copyState = state => state && { size: state.size, root: Buffer.from(state.root) };
const sameState = (a, b) => a === null || b === null ? a === b : a.size === b.size && a.root.equals(b.root);
const isState = (size, root) => typeof size === 'bigint' && size >= 0n && size <= 0xffffffffffffffffn && root !== null && (size > 0n || root.equals(emptyRoot));
const copyFiles = files => files.map(({ path, bytes }) => ({ path, bytes: copyBytes(bytes, bytes.byteLength) }));

function admitSigner(origin, value) {
  requireValue(value !== null && typeof value === 'object' && !utilTypes.isProxy(value), 'TLOG_COMMIT_SETTINGS');
  const { publicKey: candidate, sign } = value;
  requireValue(typeof sign === 'function', 'TLOG_COMMIT_SETTINGS');
  const publicKey = admitMlDsa87PublicKey(candidate);
  return { publicKey, sign, keyID: mlDsa87C2spKeyID(origin, publicKey), signatureLength: 4627, verify: verifyCosignature };
}

// Gives the state from which the call to repeat started its `replace`.
function admitRepeat(repeat) {
  const plain = value => value !== null && typeof value === 'object' && !utilTypes.isProxy(value);
  requireValue(plain(repeat), 'TLOG_COMMIT_SETTINGS');
  const { previous } = repeat;
  if (previous === null) return null;
  requireValue(plain(previous), 'TLOG_COMMIT_SETTINGS');
  const { size } = previous, root = copyBytes(previous.root, 32);
  requireValue(isState(size, root), 'TLOG_COMMIT_SETTINGS');
  return { size, root };
}

function admitSettings(settings, store, outcome) {
  try {
    requireValue(settings !== null && settings !== undefined, 'TLOG_COMMIT_SETTINGS');
    // Until it is known whether the entries are in the log, no error may say that they are not.
    // `repeat` is therefore read before all that can fail, and once.
    outcome.entries = 'UNKNOWN';
    const { repeat } = settings;
    if (repeat === undefined) outcome.entries = 'NOT_COMMITTED';
    else outcome.previous = admitRepeat(repeat);
    const { origin, publicKey, sign, clock, attempts = 4, previousKey, record } = settings;
    const methods = Object.fromEntries(['read', 'readFile', 'replace', 'writeFile', 'publish'].map(name => [name, store[name].bind(store)]));
    requireValue(typeof clock === 'function' && (record === undefined || typeof record === 'function') &&
      Number.isInteger(attempts) && attempts >= 1 && attempts <= maxAppendAttempts, 'TLOG_COMMIT_SETTINGS');
    const signers = [admitSigner(origin, { publicKey, sign })];
    if (previousKey !== undefined) {
      signers.push(admitSigner(origin, previousKey));
      // Equal keys have equal IDs. A checkpoint cannot have two lines with one name and key ID.
      requireValue(!signers[0].keyID.equals(signers[1].keyID), 'TLOG_COMMIT_SETTINGS');
    }
    return { origin, clock, attempts, methods, record, signers };
  } catch { throw failure('TLOG_COMMIT_SETTINGS'); }
}

// The store is outside this module, so its state is checked like input. The caller does not
// get what `read` threw: only TLOG_COMMIT_PUBLISH has a cause. Exported for tlog-restore.mjs
// only; not a public entry point.
export async function readState(read) {
  try {
    const value = await read();
    if (value === null) return { previous: null, size: 0n, root: Buffer.from(emptyRoot), files: [] };
    requireValue(!utilTypes.isProxy(value), 'TLOG_COMMIT_READ');
    const { size, files } = value, root = copyBytes(value.root, 32);
    requireValue(!utilTypes.isProxy(files) && Array.isArray(files), 'TLOG_COMMIT_READ');
    requireValue(isState(size, root), 'TLOG_COMMIT_READ');
    // By index, because the array can have methods and an iterator of its own.
    // The length is read once: a getter of an item could make the array shorter.
    const { length } = files, copies = [];
    for (let i = 0; i < length; i++) {
      requireValue(Object.hasOwn(files, i), 'TLOG_COMMIT_READ');
      const { path, bytes: given } = files[i], bytes = copyBytes(given, given.byteLength);
      requireValue(typeof path === 'string' && bytes !== null, 'TLOG_COMMIT_READ');
      (path.startsWith('tile/entries/') ? parseEntriesPath : parseTilePath)(path);
      copies.push({ path, bytes });
    }
    return { previous: { size, root }, size, root, files: copies };
  } catch { throw failure('TLOG_COMMIT_READ'); }
}

async function readFiles(readFile, wanted) {
  const files = new Map();
  for (const path of new Set(wanted.map(({ path }) => path))) {
    let bytes;
    try { bytes = await readFile(path); } catch { throw failure('TLOG_COMMIT_READ', { path }); }
    if (bytes !== null) files.set(path, bytes);
  }
  return files;
}

async function readOldFiles(readFile, size) {
  const { tiles, bundles } = requiredAppendFiles(size);
  return readFiles(readFile, [...tiles, ...bundles]);
}

// `replace` writes only if the stored state is `previous`, so an earlier call that started
// from there can have added its entries at that size only. The state is another one now.
// Returns the size and root at the end of the entries, or null if others are in that place.
// The earlier `replace` can then never take effect. If the entries end the state, the files that
// the next append needs are among those that are checked here. In a full bundle, a wrong entry of
// another call does not matter.
async function findEntries(readFile, { previous: stored, size, root }, previous, added) {
  const start = previous?.size ?? 0n, end = start + BigInt(added.length);
  requireValue(size > start || start === 0n && stored !== null, 'TLOG_COMMIT_READ');
  const { tiles, bundles } = size < end ? { tiles: [], bundles: [] } : requiredEntryFiles(size, start, end), own = [...bundles, ...tiles];
  const smaller = [start, end].filter(at => at > 0n && at < size);
  const files = await readFiles(readFile, [...own, ...smaller.flatMap(at => requiredTiles(size, 0n, at))]);
  // The tile functions refuse files that they do not need.
  const pick = wanted => new Map(wanted.filter(({ path }) => files.has(path)).map(({ path }) => [path, files.get(path)]));
  const rootAt = at => at === size ? root : consistencyProofFromTiles({ size, root }, at, pick(requiredTiles(size, 0n, at))).oldRoot;
  requireValue(start === 0n || rootAt(start).equals(previous.root), 'TLOG_COMMIT_READ');
  if (size < end) return null;
  const found = ownEntriesFromTiles({ size, root }, start, end, pick(own)).every(({ entry }, i) => entry.equals(added[i]));
  return found ? { size: end, root: Buffer.from(rootAt(end)) } : null;
}

// Writes the files of a stored state to their public paths, and then marks them as written.
// Another call can have done the same or have stored a larger state, so the result of the
// second replace does not matter. If it is lost, a later call writes the same bytes again.
async function writeFiles({ writeFile, replace }, { size, root, files }) {
  if (files.length === 0) return;
  for (const { path, bytes } of files) {
    let written;
    try { written = await writeFile(path, copyBytes(bytes, bytes.length)); } catch { written = false; }
    requireValue(written === true, 'TLOG_COMMIT_FILE', { path });
  }
  try { await replace({ size, root: Buffer.from(root) }, { size, root: Buffer.from(root), files: [] }); } catch { /* see above */ }
}

// Each key signs the same tree with the same time. No line is returned if one key fails.
async function signCheckpoint({ origin, clock, signers }, { size, root }) {
  const at = readClock(clock);
  requireValue(Number.isSafeInteger(at) && at > 0, 'TLOG_COMMIT_CLOCK');
  const context = { name: origin, origin, start: 0n, end: size, root, timestamp: BigInt(at) };
  let checkpoint = `${origin}\n${size}\n${root.toString('base64')}\n\n`;
  for (const { sign, ...signer } of signers) {
    let signed;
    try { signed = await sign(subtreeInput(context)); } catch { throw failure('TLOG_COMMIT_SIGNER'); }
    try { checkpoint += cosignatureLine(context, signed, signer); } catch { throw failure('TLOG_COMMIT_SIGNATURE'); }
  }
  return { timestamp: context.timestamp, checkpoint };
}

// Reads the state and says whether one larger than `state` is stored. This is used before and
// after `state` is signed, because the key must not sign a smaller size after a larger one
// (draft section 9). The call that stored the larger state signs that one, or a later call does.
async function isCovered(read, { size, root }) {
  const latest = await readState(read);
  requireValue(latest.size > size || latest.size === size && latest.root.equals(root), 'TLOG_COMMIT_READ');
  return latest.size > size;
}

async function commit(entries, settings, store, outcome) {
  const { attempts, methods, record, ...log } = admitSettings(settings, store, outcome);
  // The caller can change its entries while the store works.
  const added = admitEntries(0n, entries);
  let state, open = outcome.entries === 'UNKNOWN';
  const first = open ? outcome.previous : null;
  requireValue(!open || added.length > 0, 'TLOG_COMMIT_SETTINGS');
  for (let attempt = 0; ; attempt++) {
    requireValue(attempt < attempts, 'TLOG_COMMIT_BUSY');
    state = await readState(methods.read);
    // An earlier call can have stopped before its files were written. They are needed below,
    // and the next state no longer has them. The steps below read only the last files
    // again, so a wrong full file would stay at its public path without an error.
    checkStoredFiles(state, state.files);
    await writeFiles(methods, state);
    let next;
    try {
      if (open && !sameState(state.previous, first)) {
        const found = await findEntries(methods.readFile, state, first, added);
        open = false;
        delete outcome.previous;
        outcome.entries = found ? 'COMMITTED' : 'NOT_COMMITTED';
        if (found) {
          outcome.size = found.size;
          state = found;
          break;
        }
      }
      next = appendEntries(state, added, await readOldFiles(methods.readFile, state.size));
    } catch (error) {
      // A log can remove partial files of a smaller size (see removablePartialFiles). If the
      // state is still the same, the file is lost.
      if (error.code !== 'TLOG_TILES_MISSING' || !await isCovered(methods.read, state)) throw error;
      continue;
    }
    if (added.length === 0) break;
    if (record !== undefined) {
      // After this the caller can stop at any time and repeat the call from the recorded state.
      // The one recorded before is no longer needed: no `replace` from there can take effect.
      let recorded;
      try { recorded = await record(copyState(state.previous)); } catch { /* reported below */ }
      requireValue(recorded === true, 'TLOG_COMMIT_RECORD');
    }
    let replaced;
    Object.assign(outcome, { entries: 'UNKNOWN', previous: copyState(state.previous) });
    try {
      replaced = await methods.replace(copyState(state.previous),
        { size: next.size, root: Buffer.from(next.root), files: copyFiles(next.files) });
    } catch { throw failure('TLOG_COMMIT_STORE'); }
    requireValue(typeof replaced === 'boolean', 'TLOG_COMMIT_STORE');
    if (!open || replaced) delete outcome.previous;
    if (replaced) {
      Object.assign(outcome, { entries: 'COMMITTED', size: next.size });
      state = next;
      await writeFiles(methods, state);
      break;
    }
    if (!open) outcome.entries = 'NOT_COMMITTED';
  }
  const { size, root } = state, covered = { size, root, checkpoint: null, published: false };
  if (await isCovered(methods.read, state)) return covered;
  const { timestamp, checkpoint } = await signCheckpoint(log, state);
  // Another call can have stored and signed a larger state while the signers worked. The
  // checkpoint of the smaller size is then not released.
  if (await isCovered(methods.read, state)) return covered;
  // The caller needs what `publish` threw: it can be the evidence of a fork. Nothing of it is
  // read or changed here.
  let published, thrown;
  try { published = await methods.publish({ size, root: Buffer.from(root), timestamp }, checkpoint); } catch (cause) { thrown = { cause }; }
  requireValue(typeof published === 'boolean', 'TLOG_COMMIT_PUBLISH', thrown);
  return { size, root, checkpoint, published };
}

// `store.read()` gives the latest state `{ size, root, files }` or null. `store.replace(
// previous, state)` writes the state if the stored one still has the size and root of
// `previous`, or if there is none and `previous` is null. `store.readFile(path)` and
// `store.writeFile(path, bytes)` use the public files, and `store.publish(state,
// checkpoint)` writes the checkpoint that clients read. It must keep one of a larger size, and
// the witness lines that clients need: the new checkpoint has none (see tlog-publish.mjs).
//
// Each error has `entries`, which says whether the new entries are in the stored state:
// NOT_COMMITTED, COMMITTED with the new `size`, or UNKNOWN. An UNKNOWN error can lack
// `previous` if the repeat setting could not be read or admitted. Otherwise `previous`
// is the state the entries were to follow. After UNKNOWN the caller uses the last known
// `previous` to repeat the call with the same entries and `settings.repeat: { previous }`
// until an answer is not UNKNOWN. The entries are then added
// only if they are not at that place. `settings.record(previous)` stores this state for a
// process that can stop during a call: it is called before each `replace` with new entries,
// and returns true after `previous` is durable. The caller then repeats the call from the last
// recorded state, also if the call gave no error. Without it, a `previous` from an earlier
// error can be out of date after a stop, and the entries can be added twice. A caller that
// repeats a call without `settings.repeat` adds entries twice that are in the state. A call
// without entries finishes what an earlier one left: it writes the files, and signs and
// publishes the checkpoint. If a larger state is stored before the signature is complete, the
// call succeeds without a checkpoint: the entries are in the log, `checkpoint` is null, and the
// checkpoint of the larger size covers them. If appends always overlap, none of them publishes
// a checkpoint, so finish one call before the next one starts (draft section 9).
//
// If `publish` throws, the error TLOG_COMMIT_PUBLISH has the thrown value as its `cause`. If that
// is TLOG_PUBLISH_FORK or TLOG_PUBLISH_ROOT of publishCheckpoint, the stored state is a fork:
// keep the evidence of the first, or both checkpoints for the second, and make no other append,
// also none without entries, until a person has found out which tree is right.
//
// After a restore of the state store, call `checkLogState` first (see tlog-restore.mjs).
//
// While a log changes its ML-DSA-87 key, `settings.previousKey: { publicKey, sign }` adds a
// line by the old key after that of `publicKey` (draft section 5).
export async function commitAppend(entries, settings, store) {
  const outcome = { entries: 'NOT_COMMITTED' };
  try { return await commit(entries, settings, store, outcome); }
  catch (error) { throw Object.assign(error, outcome); }
}
