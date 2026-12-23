// Runs the cases of vectors/quorum-intersection.json. Used by the vector builder and the
// Node test only.
import { createHash } from 'node:crypto';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { noteOf, treeOf } from './checkpoint-follow-fixtures.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { quorumIntersection } from './quorum-intersection.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';

// `<name:i>` is key i of the witness `name`. Its raw public key is SHAKE256 of a label, so
// nobody has a private key for it. `<id>` is a key of the vector.
const spkiPrefix = '30820a32300b060960864801650304031303820a2100', expanded = new Map();
function placeholderKey(vector, id) {
  if (vector.keys[id]) return verifierKey(vector.keys[id]);
  const [name, index] = id.split(':');
  if (index === undefined) throw new Error(`no key ${id}`);
  if (!expanded.has(id)) expanded.set(id, verifierKey({ role: 'witness', name: `witness.example/${name}`, algorithm: 'ml-dsa-87',
    spkiHex: spkiPrefix + createHash('shake256', { outputLength: 2592 }).update(`${vector.keyLabelAscii}${name}:${index}`).digest('hex') }));
  return expanded.get(id);
}
export const policyOf = (vector, lines) => parseTlogPolicy(Buffer.from(lines.map(line => line.replace(/<([a-z0-9:-]+)>/g, (_, id) => placeholderKey(vector, id)) + '\n').join('')));

const names = list => list.map(({ name }) => name.toString());
export function runPolicy(vector, item) {
  const { first, second, common, ...numbers } = quorumIntersection(policyOf(vector, item.policy));
  return { ...numbers, first: names(first), second: names(second), common: names(common) };
}

// Two checkpoints of one log go through the policy and are compared with each other.
export async function runFork(vector, item) {
  const policy = policyOf(vector, item.policy), notes = item.notes.map(side => noteOf(vector, side)), { at } = vector;
  const results = notes.map(note => { try { verifyCheckpointPolicy(note, policy, { at }); return 'MET'; } catch (error) { if (typeof error.code !== 'string') throw error; return error.code; } });
  const { result } = await compareCheckpoints(...notes, policy, { at, readTile: path => treeOf(vector, item.notes[1].checkpoint).read(path) });
  return { minKeys: quorumIntersection(policy).minKeys, results, comparison: result };
}
