// Names the listed witness keys that signed two checkpoints of one log whose statements
// cannot both be true. It works offline on the evidence of checkpoint-follow.mjs. It
// opens no connection, stores nothing and sends no report.
import { admittedPolicy } from './tlog-policy.mjs';
import { lineVerifies, needsNoProof, readEvidence, requireInconsistency } from './checkpoint-follow.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';

const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };

// `evidence` has the fields of verifyInconsistency: `storedNote`, `receivedNote`,
// `computedRoot` and `proof`. For two notes that need a proof, a null root and an empty
// proof make no statement about the trees, and only the times are compared. A log
// signature is not required, because the line of a witness covers the origin, size and root.
export function witnessFaults(evidence, policy) {
  const admitted = admittedPolicy(policy);
  const inspected = readEvidence(evidence);
  const { storedNote, receivedNote, computedRoot, proofLength } = inspected;
  const stored = parseMonitorCheckpointEnvelope(storedNote), received = parseMonitorCheckpointEnvelope(receivedNote);
  const { origin } = stored;
  requireValue(origin === received.origin, 'CHECKPOINT_FOLLOW_ORIGIN');
  requireValue(admitted.logs.some(({ key }) => key.name === origin), 'WITNESS_FAULTS_ORIGIN');

  // Evidence that is given has to hold. Two signatures of one statement are no fault, also
  // if the statement is an empty tree with a wrong root.
  const given = needsNoProof(stored, received) || computedRoot !== null || proofLength > 0;
  if (given) requireInconsistency(stored, received, inspected);
  const twoTrees = given && !(stored.size === received.size && stored.root.equals(received.root));

  const witnesses = [];
  for (const { name, key } of admitted.witnesses) {
    // A line that does not verify leaves its key out and does not hide the other keys.
    const [first, second] = [stored, received].map(checkpoint => {
      const line = checkpoint.signatures.find(item => item.name === key.name && item.keyID.equals(key.keyID));
      return line && lineVerifies(checkpoint, line.signature, key)
        ? { size: checkpoint.size, root: Buffer.from(checkpoint.root), timestamp: line.signature.readBigUInt64BE(0) } : null;
    });
    if (!first || !second) continue;
    const smallerLater = first.timestamp < second.timestamp ? second.size < first.size
      : second.timestamp < first.timestamp && first.size < second.size;
    witnesses.push({ name: Buffer.from(name, 'latin1'), keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm,
      stored: first, received: second,
      faults: [...(twoTrees ? ['INCONSISTENT_TREES'] : []), ...(smallerLater ? ['SMALLER_LATER'] : [])] });
  }
  return { origin, witnesses };
}
