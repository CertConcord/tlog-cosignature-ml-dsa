// Expands the cases of vectors/tlog-policy-mldsa87-log.json. Used by the vector builder and
// the Node test only.
import { createHash } from 'node:crypto';
import { checkpointBody } from './key-rotation-fixtures.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';

const u64 = value => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(value)); return bytes; };
const text = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);

// The bytes that the line signs. subtreeInput refuses some of these values.
export function messageOf({ origin, size, rootHex }, { timestamp, signed }) {
  if (signed.noteText) return Buffer.from(checkpointBody({ origin, size, rootHex }));
  return Buffer.concat([Buffer.from('subtree/v1\n\0'), text(signed.name ?? origin), u64(timestamp), text(signed.origin ?? origin),
    u64(signed.start ?? 0), u64(size), Buffer.from(rootHex, 'hex')]);
}
export const linesOf = ({ origin, keyIDs }, { line: { keyID, timestamp, signature } }) =>
  [`\u2014 ${origin} ${Buffer.concat([Buffer.from(keyIDs[keyID], 'hex'), u64(timestamp), Buffer.from(signature, 'base64')]).toString('base64')}\n`];
export const noteOf = (vector, item) => `${checkpointBody(vector)}\n${linesOf(vector, item).join('')}`;

export function outcomeOf(vector, item) {
  const note = noteOf(vector, item), policy = parseTlogPolicy(Buffer.from(`log ${vector.vkey}\nquorum none\n`));
  const result = { noteSha256: createHash('sha256').update(note).digest('hex') };
  try {
    verifyCheckpointPolicy(note, policy, { at: vector.at, maxFutureSkew: vector.maxFutureSkew });
    return { expected: 'VALID', ...result };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code, ...result };
  }
}
