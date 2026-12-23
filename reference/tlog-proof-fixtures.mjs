// Expands the file descriptions of vectors/tlog-proof.json. Used by the vector
// builder and the Node test only.
export function proofBytes(vector, { head, checkpoint, fileHex }) {
  if (fileHex !== undefined) return Buffer.from(fileHex, 'hex');
  const text = head.replace(/<zeros:([0-9]+)>/, (_, count) => Buffer.alloc(Number(count)).toString('base64'));
  return Buffer.from(text + (checkpoint === null ? '' : vector.checkpoints[checkpoint]), 'utf8');
}

export function describeProof(result) {
  return { index: String(result.index), origin: result.origin, size: String(result.size), rootHex: result.root.toString('hex'),
    quorumNone: result.quorumNone, witnesses: result.witnesses.map(item => item.name.toString('latin1')) };
}
