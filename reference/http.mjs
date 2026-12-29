import { types as utilTypes } from 'node:util';
import { admitPreviousKey } from './add-checkpoint.mjs';
import { subtreeInput, verifyCosignature } from './extension.mjs';
import { syncValue } from './sync-value.mjs';
import { copiedSignature, parseCheckpointEnvelope, parseSubtreeRequest, verifySubtreeRequestForClient, verifySubtreeRequestForHttp } from './transport.mjs';

const failure = code => Object.assign(new Error(code), { code });
const empty = status => ({ status, body: '' });
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const maxRequestBytes = 1048576;

// The same exchange for a raw HTTP request body, decoded as strict UTF-8.
// Malformed UTF-8, including surrogate and overlong encodings, and a leading
// byte order mark are client errors.
export function processSignSubtreeBytes(requestBytes, settings) {
  const originKnown = settings?.originKnown;
  if (typeof originKnown !== 'function') throw failure('SUBTREE_POLICY');
  const sign = settings?.sign;
  if (typeof sign !== 'function') throw failure('SUBTREE_POLICY');
  if (utilTypes.isProxy(requestBytes) || !utilTypes.isUint8Array(requestBytes)) throw failure('SUBTREE_REQUEST_BYTES');
  const length = Reflect.apply(nativeByteLength, requestBytes, []);
  if (length > maxRequestBytes) return empty(400);
  let requestText;
  try {
    const backing = Reflect.apply(nativeBuffer, requestBytes, []);
    const offset = Reflect.apply(nativeByteOffset, requestBytes, []);
    requestText = strictUtf8.decode(new NativeUint8Array(backing, offset, length));
  } catch (error) {
    if (error instanceof TypeError || error instanceof RangeError) return empty(400);
    throw error;
  }
  const { name, publicKey, at, maxFutureSkew, previousKey } = settings;
  return processSignSubtree(requestText, { name, publicKey, at, maxFutureSkew, originKnown, sign, previousKey });
}

// A synchronous, stateless /sign-subtree exchange. The caller owns origin
// admission, witness key custody, durable state and the actual HTTP server.
// While the witness changes its key, the optional `previousKey: { publicKey, sign }`
// also serves a request whose checkpoint line is by the old key. The key of that one
// line signs the response, so a line of one key never gets a signature of the other.
export function processSignSubtree(requestText, settings) {
  const { name, publicKey, at, maxFutureSkew, originKnown, sign, previousKey } = settings;
  if (typeof originKnown !== 'function' || typeof sign !== 'function') throw failure('SUBTREE_POLICY');
  let previous = null;
  if (previousKey !== undefined) {
    try { previous = admitPreviousKey(name, publicKey, previousKey); } catch { throw failure('SUBTREE_POLICY'); }
  }

  let line;
  try {
    [line] = parseCheckpointEnvelope(parseSubtreeRequest(requestText).checkpoint).signatures;
  } catch (error) {
    if (typeof error?.code === 'string') return empty(400);
    throw error;
  }

  // The key ID selects the key. The checks below compare the name and verify the line.
  const old = previous !== null && line.keyID.equals(previous.keyID);
  let request, admittedKey;
  try {
    ({ request, publicKey: admittedKey } = old
      ? verifySubtreeRequestForClient(requestText, { name, publicKey: previous.publicKey, at, maxFutureSkew })
      : verifySubtreeRequestForHttp(requestText, { name, publicKey, at, maxFutureSkew }));
  } catch (error) {
    if (error?.code === 'SUBTREE_PROOF') return empty(422);
    if (error?.code === 'SUBTREE_CHECKPOINT_EXTENSIONS') return empty(400);
    if (['SUBTREE_WITNESS_KEY', 'CHECKPOINT_SIGNATURE', 'CHECKPOINT_FUTURE', 'CHECKPOINT_TIMESTAMP_ZERO'].includes(error?.code)) return empty(403);
    throw error;
  }

  const known = syncValue(originKnown(request.origin));
  if (typeof known !== 'boolean') throw failure('SUBTREE_POLICY');
  if (!known) return empty(404);

  const context = { name, origin: request.origin, start: request.start, end: request.end,
    root: request.root, timestamp: 0n };
  const signer = old ? previous : { sign, signatureLength: 4627, verify: verifyCosignature };
  const { sign: signInput, signatureLength, verify } = signer;
  const signature = copiedSignature(syncValue(signInput(subtreeInput(context))), signatureLength);
  if (!verify(context, signature, admittedKey)) throw failure('SUBTREE_SIGNER_SIGNATURE');
  return { status: 200, body: signature.toString('base64') + '\n' };
}
