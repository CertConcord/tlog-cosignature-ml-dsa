// Reads, writes and checks C2SP tlog-proof files offline.
// Format: C2SP tlog-proof.md at 09f3e519fe79bcbdccadcf821182e3b488a14d71 (untagged).
// Nothing here opens a network connection or signs.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { parseCheckpointEnvelope, validSubtreeProof } from './transport.mjs';

const failure = code => Object.assign(new Error(code), { code });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const maxTlogProofBytes = 2097152;
// A checkpoint size can reach 2^64-1; above 2^63 leaves a path has 64 hashes.
export const maxInclusionProofHashes = 64;
const header = 'c2sp.org/tlog-proof@v1';

function copyBytes(value, maximum, code) {
  requireValue(!utilTypes.isProxy(value) && utilTypes.isUint8Array(value), code);
  const length = Reflect.apply(nativeByteLength, value, []);
  requireValue(length <= maximum, code);
  const copy = Buffer.alloc(length);
  copy.set(new NativeUint8Array(Reflect.apply(nativeBuffer, value, []), Reflect.apply(nativeByteOffset, value, []), length));
  return copy;
}
function hash32(value, code) {
  const copy = copyBytes(value, 32, code);
  requireValue(copy.length === 32, code);
  return copy;
}
function base64Bytes(text, code) {
  requireValue(/^[A-Za-z0-9+/]*={0,2}$/.test(text), code);
  const bytes = Buffer.from(text, 'base64');
  requireValue(bytes.toString('base64') === text, code);
  return bytes;
}

// RFC 6962 Section 2.1 leaf hash. What the log records for an application
// object is defined by the application, not by the proof format.
export function tlogLeafHash(record) {
  return createHash('sha256').update(Buffer.from([0])).update(copyBytes(record, Infinity, 'TLOG_PROOF_RECORD')).digest();
}

const parsed = new WeakMap();

// Splits a proof file without verifying it. No field is authenticated yet, and
// the extra data never is: no signature or hash in the file covers it.
export function parseTlogProof(bytes) {
  let text;
  try { text = strictUtf8.decode(copyBytes(bytes, maxTlogProofBytes, 'TLOG_PROOF_ENCODING')); } catch { throw failure('TLOG_PROOF_ENCODING'); }
  const cut = text.indexOf('\n\n');
  requireValue(cut > 0, 'TLOG_PROOF_SYNTAX');
  const lines = text.slice(0, cut).split('\n');
  requireValue(lines.shift() === header, 'TLOG_PROOF_SYNTAX');
  let extra = null;
  if (lines[0]?.startsWith('extra ')) extra = base64Bytes(lines.shift().slice(6), 'TLOG_PROOF_EXTRA');
  requireValue(lines[0]?.startsWith('index '), 'TLOG_PROOF_SYNTAX');
  const digits = lines.shift().slice(6);
  requireValue(digits.length <= 20 && /^(0|[1-9][0-9]*)$/.test(digits), 'TLOG_PROOF_INDEX');
  const index = BigInt(digits);
  requireValue(index <= 0xffffffffffffffffn, 'TLOG_PROOF_INDEX');
  requireValue(lines.length <= maxInclusionProofHashes, 'TLOG_PROOF_LIMIT');
  const proof = lines.map(line => {
    const node = base64Bytes(line, 'TLOG_PROOF_HASH');
    requireValue(node.length === 32, 'TLOG_PROOF_HASH');
    return node;
  });
  const checkpoint = text.slice(cut + 2);
  parseCheckpointEnvelope(checkpoint);
  const result = Object.freeze({ index, proof: Object.freeze(proof.map(node => Buffer.from(node))), checkpoint, unauthenticatedExtra: extra });
  parsed.set(result, { index, proof, checkpoint });
  return result;
}

// Writes a proof file. This checks structure only: it verifies neither the
// checkpoint signatures nor the inclusion proof.
export function formatTlogProof({ index, proof, checkpoint, unauthenticatedExtra = null }) {
  requireValue(typeof index === 'bigint', 'TLOG_PROOF_INDEX');
  requireValue(!utilTypes.isProxy(proof) && Array.isArray(proof), 'TLOG_PROOF_HASH');
  const count = proof.length;
  requireValue(count <= maxInclusionProofHashes, 'TLOG_PROOF_LIMIT');
  requireValue(typeof checkpoint === 'string', 'CHECKPOINT_ENCODING');
  let head = header + '\n';
  if (unauthenticatedExtra !== null) {
    const extra = copyBytes(unauthenticatedExtra, maxTlogProofBytes, 'TLOG_PROOF_EXTRA');
    // The format omits the line when there is no extra data.
    requireValue(extra.length > 0, 'TLOG_PROOF_EXTRA');
    head += `extra ${extra.toString('base64')}\n`;
  }
  head += `index ${index}\n`;
  for (let i = 0; i < count; i++) {
    requireValue(Object.hasOwn(proof, i), 'TLOG_PROOF_HASH');
    head += hash32(proof[i], 'TLOG_PROOF_HASH').toString('base64') + '\n';
  }
  const bytes = Buffer.from(`${head}\n${checkpoint}`, 'utf8');
  parseTlogProof(bytes);
  requireValue(index < parseCheckpointEnvelope(checkpoint).size, 'TLOG_PROOF_INDEX_RANGE');
  return bytes;
}

// Checks a parsed proof for one leaf hash: first the checkpoint under the
// policy, then the index, then the inclusion proof.
export function verifyTlogProof(proofFile, leafHash, policy, settings) {
  const admitted = parsed.get(proofFile);
  requireValue(admitted, 'TLOG_PROOF');
  const leaf = hash32(leafHash, 'TLOG_PROOF_LEAF_HASH');
  const { index, proof, checkpoint } = admitted;
  const verified = verifyCheckpointPolicy(checkpoint, policy, settings);
  requireValue(index < verified.size, 'TLOG_PROOF_INDEX_RANGE');
  // An inclusion proof is the subtree consistency proof of [index, index + 1).
  requireValue(validSubtreeProof({ start: index, end: index + 1n, root: leaf, proof }, verified), 'TLOG_PROOF_INCLUSION');
  return { index, ...verified };
}
