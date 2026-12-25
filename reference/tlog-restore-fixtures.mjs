// Runs the cases of tlog-restore.json, tlog-restore-same-size.json, tlog-restore-null-state.json
// and tlog-restore-removed-files.json in vectors. Used by the vector builders and the Node test only.
import { emptyTreeHash } from './consistency.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { appendEntries, removablePartialFiles, requiredAppendFiles } from './tlog-tiles.mjs';
import { noteOf, policyOf } from './tlog-publish-fixtures.mjs';

export { noteOf, policyOf };
export const entriesOf = (vector, who, count) => Array.from({ length: count }, (_, i) => Buffer.from(`${vector.recordPrefixAscii}${who}-${i}`));

// A tree is a list of appends, each with a name for its records and their number. Gives the
// state after each append, with the files that the append made.
const built = new Map();
export function statesOf(vector, id) {
  if (!built.has(id)) {
    const files = new Map(), states = [];
    let state = { size: 0n, root: emptyTreeHash };
    for (const [who, count] of vector.trees[id]) {
      const { tiles, bundles } = requiredAppendFiles(state.size);
      state = appendEntries(state, entriesOf(vector, who, count), new Map([...tiles, ...bundles].map(({ path }) => [path, files.get(path)])));
      for (const { path, bytes } of state.files) files.set(path, bytes);
      states.push(state);
    }
    built.set(id, states);
  }
  return built.get(id);
}
export const lastState = (vector, id) => statesOf(vector, id).at(-1);

const changes = {
  missing: () => null,
  flip: bytes => { const copy = Buffer.from(bytes); copy[copy.length - 1] ^= 1; return copy; },
  // One hash or entry less than the path says.
  cut: (bytes, path) => {
    if (!path.startsWith('tile/entries/')) return bytes.subarray(0, bytes.length - 32);
    let at = 0, last = 0;
    while (at < bytes.length) { last = at; at += 2 + bytes.readUInt16BE(at); }
    return bytes.subarray(0, last);
  },
  throw: () => { throw new Error('store'); },
};
const damaged = {
  'short-root': state => ({ ...state, root: state.root.subarray(1) }),
  'number-size': state => ({ ...state, size: Number(state.size) }),
  'no-files': ({ size, root }) => ({ size, root }),
  'no-value': () => undefined,
};

// `written` lists the trees whose files were written, in this order, with all their appends.
export function filesOf(vector, { written }) {
  const files = new Map();
  for (const id of written) for (const state of statesOf(vector, id)) for (const { path, bytes } of state.files) files.set(path, bytes);
  return files;
}

export function stateOf(vector, value) {
  if (value === null) return null;
  if (value.size !== undefined) return { size: BigInt(value.size), root: Buffer.from(value.rootHex, 'hex'), files: [] };
  const { size, root, files } = lastState(vector, value.tree);
  const state = { size, root, files: value.pending ? files : [] };
  return value.fault ? damaged[value.fault](state) : state;
}

// `removedBySize` removes the files that removablePartialFiles gives for this size, after all
// files were written.
export async function runCase(vector, item) {
  const files = filesOf(vector, item), reads = [], notes = item.notes.map(note => noteOf(vector, note));
  const readFile = async path => {
    reads.push(path);
    const bytes = files.get(path) ?? null, change = item.changes?.[path];
    return change ? changes[change](bytes, path) : bytes;
  };
  const hex = bytes => bytes && bytes.toString('hex');
  const removed = item.removedBySize ? removablePartialFiles(BigInt(item.removedBySize), [...files.keys()]) : [];
  for (const path of removed) files.delete(path);
  const extraOutcome = item.removedBySize ? { removed } : {};
  const treeText = tree => tree && { size: String(tree.size), rootHex: hex(tree.root) };
  try {
    const answer = await checkLogState(stateOf(vector, item.state), notes, policyOf(vector, item.policy), { readFile });
    const { result, largest: { note, ...largest }, next, conflicts, ...rest } = answer;
    if (Object.keys(rest).length || next && next.files.length) throw new Error('unexpected content');
    return { answer, notes, outcome: { result, largest: { ...treeText(largest), note }, next: treeText(next),
      conflicts: conflicts.map(({ note: index, evidence }) => ({ note: index, evidence: evidence && {
        notes: [notes.indexOf(evidence.storedNote), notes.indexOf(evidence.receivedNote)],
        computedRootHex: hex(evidence.computedRoot), proof: evidence.proof.map(hex) } })), reads, ...extraOutcome } };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    const { code, ...extra } = error;
    if (error.message !== code || 'cause' in error) throw new Error('error with other content');
    return { notes, outcome: { code, ...extra, ...(extra.index !== undefined && { index: String(extra.index) }), reads, ...extraOutcome } };
  }
}
export const expectedOf = ({ result, code, fault }) => result ?? (fault ? `${code}_${fault}` : code);
