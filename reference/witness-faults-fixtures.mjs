// Runs the cases of vectors/witness-faults.json. Used by the vector builder and the Node
// test only.
import { noteOf, policyOf } from './checkpoint-follow-fixtures.mjs';
import { witnessFaults } from './witness-faults.mjs';

export const evidenceOf = (vector, { stored, received, evidence }) => ({
  storedNote: noteOf(vector, stored), receivedNote: noteOf(vector, received),
  computedRoot: evidence.computedRootHex === null ? null : Buffer.from(evidence.computedRootHex, 'hex'),
  proof: evidence.proof.map(hash => Buffer.from(hash, 'hex')),
});
const side = ({ size, root, timestamp }) => ({ size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp) });

export function runCase(vector, item) {
  try {
    const { origin, witnesses } = witnessFaults(evidenceOf(vector, item), policyOf(vector, item.policy));
    return {
      expected: witnesses.map(({ name, faults }) => `${name}:${faults.join('+') || 'NONE'}`).join(' ') || 'NO_COMMON_KEY', origin,
      witnesses: witnesses.map(({ name, keyName, keyIDHex, algorithm, stored, received, faults }) =>
        ({ name: name.toString(), keyName, keyIDHex, algorithm, stored: side(stored), received: side(received), faults })),
    };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code };
  }
}
