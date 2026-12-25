// Runs the cases of vectors/witness-restore.json. Used by the vector builder and the Node test
// only. Trees, log lines and other keys come from three earlier vector files.
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { sha } from './checkpoint-follow-fixtures.mjs';
import { checkpointBody } from './key-rotation-fixtures.mjs';
import { parseVerifierKey } from './tlog-policy.mjs';
import { filesOf, lastState } from './tlog-restore-fixtures.mjs';
import { checkWitnessState } from './witness-restore.mjs';

const read = name => readFileSync(new URL(`../vectors/${name}.json`, import.meta.url));
const bytes = Object.fromEntries(['tlog-restore', 'key-rotation', 'tlog-policy'].map(name => [name, read(name)]));
export const sourceVectors = Object.fromEntries(Object.entries(bytes).map(([name, value]) => [`vectors/${name}.json`, sha(value)]));
const [restore, rotation, policies] = Object.values(bytes).map(value => JSON.parse(value));

// `none` and `one` are the two texts of one checkpoint in tlog-policy.json; `one` has an
// extension line.
const bodyOf = (vector, id) => policies.bodies[id] ?? checkpointBody(vector.checkpoints[id] ?? restore.checkpoints[id]);
const lineOf = (vector, id) => (vector.lines[id] ?? restore.lines[id] ?? rotation.lines[id])?.text ?? policies.lines[id];
const names = vector => new Map([policies.lines, rotation.lines, restore.lines, vector.lines].flatMap(Object.keys).map(id => [lineOf(vector, id), id]));
export const checkpointOf = (vector, id) => vector.checkpoints[id] ?? restore.checkpoints[id];
export const noteOf = (vector, value) => value.text ?? `${bodyOf(vector, value.checkpoint)}\n${value.lines.map(id => lineOf(vector, id)).join('')}`;

export function keyOf(vector, id) {
  const key = vector.keys[id] ?? restore.keys[id] ?? rotation.keys[id];
  if (key) return { name: key.name, publicKey: createPublicKey({ key: Buffer.from(key.spkiHex, 'hex'), format: 'der', type: 'spki' }) };
  const { name, publicKey } = parseVerifierKey(policies.vkeys[id], 'log');
  return { name, publicKey };
}
// The first key is the current one of the witness and the second the one before it.
export function settingsOf(vector, { witness: [current, previous], logs }) {
  const { name, publicKey } = keyOf(vector, current);
  return { name, publicKey, ...(previous && { previousKey: { publicKey: keyOf(vector, previous).publicKey } }),
    logKeys: () => logs && logs.map(id => keyOf(vector, id)) };
}

const damaged = {
  'other-origin': record => ({ ...record, origin: record.origin + '/other' }),
  'short-root': record => ({ ...record, root: record.root.subarray(1) }),
  'number-size': record => ({ ...record, size: Number(record.size) }),
  'zero-time': record => ({ ...record, timestamp: 0n }),
  'zero-size-other-root': record => ({ ...record, size: 0n }),
  'no-value': () => undefined,
};
export function recordOf(vector, value) {
  if (value === null) return null;
  const { origin, size, rootHex } = checkpointOf(vector, value.checkpoint);
  const record = { origin, size: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(value.timestamp), monitorNote: 'stored\n' };
  return value.fault ? damaged[value.fault](record) : record;
}

const changes = {
  missing: () => null,
  flip: value => { const copy = Buffer.from(value); copy[copy.length - 1] ^= 1; return copy; },
  cut: value => value.subarray(0, value.length - 32),
  throw: () => { throw new Error('store'); },
};
export const tilesOf = written => filesOf(restore, { written });
export const treeOf = id => lastState(restore, id);

export async function runCase(vector, item) {
  const files = tilesOf(item.written), reads = [], notes = item.notes.map(note => noteOf(vector, note)), known = names(vector);
  const readTile = async path => {
    reads.push(path);
    const value = files.get(path) ?? null, change = item.changes?.[path];
    return change ? changes[change](value) : value;
  };
  const hex = value => value && value.toString('hex');
  try {
    const answer = await checkWitnessState(recordOf(vector, item.record), notes, settingsOf(vector, item), { readTile });
    const { result, largest: { size, root, note }, next, conflicts, ...rest } = answer;
    if (Object.keys(rest).length) throw new Error('unexpected content');
    return { answer, notes, outcome: { result, largest: { size: String(size), rootHex: hex(root), note },
      next: next && { origin: next.origin, size: String(next.size), rootHex: hex(next.root), timestamp: String(next.timestamp),
        monitorNote: next.monitorNote && { sha256: sha(next.monitorNote), lines: next.monitorNote.slice(next.monitorNote.indexOf('\n\n') + 2).split(/(?<=\n)/).map(line => known.get(line)) } },
      conflicts: conflicts.map(({ note: index, evidence }) => ({ note: index, evidence: evidence && {
        notes: [notes.indexOf(evidence.storedNote), notes.indexOf(evidence.receivedNote)],
        computedRootHex: hex(evidence.computedRoot), proof: evidence.proof.map(hex) } })), reads } };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    const { code, ...extra } = error;
    if (error.message !== code || 'cause' in error) throw new Error('error with other content');
    return { notes, outcome: { code, ...extra, ...(extra.index !== undefined && { index: String(extra.index) }), reads } };
  }
}
export const expectedOf = ({ result, code, fault }) => result ?? (fault ? `${code}_${fault}` : code);
