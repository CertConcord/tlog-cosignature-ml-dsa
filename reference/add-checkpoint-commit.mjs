// Answers add-checkpoint requests of a witness whose state is in an asynchronous store.
// A 200 is returned only after the store has replaced the record that was compared.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { processAddCheckpointBytes } from './add-checkpoint.mjs';
import { copyBytes } from './tlog-tiles.mjs';

export const maxCommitAttempts = 16;
const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const emptyRoot = createHash('sha256').digest();
const isUint64 = value => typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;

// The store is outside this module, so its record is checked like input. No error has
// the error of the store as its cause: that one can hold the unreleased signature.
async function readRecord(read, origin) {
  try {
    const value = await read(origin);
    if (value === null) return null;
    requireValue(typeof value === 'object' && !utilTypes.isProxy(value), 'ADD_CHECKPOINT_STORE');
    const { origin: stored, size, root: storedRoot, timestamp } = value, root = copyBytes(storedRoot, 32);
    requireValue(stored === origin && isUint64(size) && isUint64(timestamp) && timestamp > 0n && root !== null &&
      (size > 0n || root.equals(emptyRoot)), 'ADD_CHECKPOINT_STORE');
    return { origin, size, root, timestamp };
  } catch { throw failure('ADD_CHECKPOINT_STORE'); }
}

// `store.read(origin)` gives the latest record or null. `store.replace(origin, previous,
// record)` writes `record` if the stored one still has the origin, size, root and timestamp
// of `previous`, or if there is none and `previous` is null. It gives true once the record
// is durable and false if the state is another one. The compare and the write are atomic
// for all processes that use the witness key.
export async function commitAddCheckpoint(requestBytes, settings, store) {
  const { name, publicKey, logKeys, sign, previousKey, clock, attempts = 4 } = settings ?? {};
  requireValue(typeof clock === 'function' && Number.isInteger(attempts) && attempts >= 1 && attempts <= maxCommitAttempts &&
    typeof store?.read === 'function' && typeof store.replace === 'function', 'ADD_CHECKPOINT_POLICY');
  const read = store.read.bind(store), replace = store.replace.bind(store);
  // The caller can change its buffer while the store works.
  const bytes = utilTypes.isProxy(requestBytes) ? null : copyBytes(requestBytes, requestBytes?.byteLength);
  requireValue(bytes !== null, 'ADD_CHECKPOINT_REQUEST_BYTES');
  const exchange = latest => processAddCheckpointBytes(bytes, { name, publicKey, at: clock(), logKeys, latest, sign, previousKey });

  // This pass ends where the state is needed, so a request without a valid log signature
  // never reaches the store.
  const stateNeeded = new Error('state needed');
  let origin;
  try { return exchange(value => { origin = value; throw stateNeeded; }); }
  catch (error) { if (error !== stateNeeded) throw error; }

  for (let attempt = 0; attempt < attempts; attempt++) {
    const previous = await readRecord(read, origin);
    const { record, ...answer } = exchange(() => previous ?? { size: 0n, timestamp: 0n });
    if (answer.status !== 200) return answer;
    const { size, root, timestamp, monitorNote } = record;
    let replaced;
    try { replaced = await replace(origin, previous, { origin, size, root, timestamp, monitorNote }); }
    catch { throw failure('ADD_CHECKPOINT_STORE'); }
    if (replaced === true) return answer;
    requireValue(replaced === false, 'ADD_CHECKPOINT_STORE');
  }
  throw failure('ADD_CHECKPOINT_BUSY');
}
