// Asks the witnesses of a C2SP tlog-policy file for signatures of one subtree and checks
// a set of such signatures offline. The caller owns the tiles, the clock, the time limit
// and the choice of the subtree. The use of the quorum for subtree signatures is a rule
// of this component.
import { types as utilTypes } from 'node:util';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { copyOwnSlots } from './array-slots.mjs';
import { readClock } from './clock.mjs';
import { postSignSubtree } from './client.mjs';
import { subtreeInput, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { isAbortSignal } from './signal.mjs';
import { admittedPolicy, countedKinds, quorumMet } from './tlog-policy.mjs';
import { copyBytes, requiredTiles, subtreeProofFromTiles } from './tlog-tiles.mjs';
import { encodeSubtreeRequest, parseCheckpointEnvelope } from './transport.mjs';

// The limit of a sign-subtree request.
const maxProofHashes = 63;
const maxSignatures = 64;
const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const plain = value => value !== null && typeof value === 'object' && !utilTypes.isProxy(value);

const keyReport = ({ name, key }) => ({ name: Buffer.from(name, 'latin1'), keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm });
const tally = (admitted, signatures, counted) => ({ signatures, quorumMet: quorumMet(admitted, counted), quorumNone: admitted.quorum === 'none', ...countedKinds(admitted) });

// `note` is a checkpoint that already has a line of each witness to ask, for example the
// result of collectWitnessLines. Everything that does not depend on a witness is checked
// before the first request, and a fault there fails the call.
export async function collectSubtreeSignatures(note, policy, { start, end, clock, maxFutureSkew = 30, readTile, signal } = {}) {
  const admitted = admittedPolicy(policy);
  requireValue(typeof clock === 'function' && typeof readTile === 'function' && isAbortSignal(signal) &&
    Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0, 'SUBTREE_COLLECT_SETTINGS');
  const now = () => {
    const at = readClock(clock);
    requireValue(Number.isSafeInteger(at) && at >= 0, 'SUBTREE_COLLECT_CLOCK');
    return at;
  };
  const checkpoint = parseCheckpointEnvelope(note);
  const { origin, size, root } = checkpoint;
  // A sign-subtree request of this component carries no extension lines.
  requireValue(checkpoint.body.split('\n').length === 4, 'SUBTREE_CHECKPOINT_EXTENSIONS');
  const logKeys = admitted.logs.map(({ key }) => key).filter(({ name }) => name === origin);
  requireValue(logSignatureStatus(checkpoint, logKeys, { at: now(), maxFutureSkew }).status === 'verified', 'SUBTREE_COLLECT_LOG_SIGNATURE');
  const paths = requiredTiles(size, start, end).map(({ path }) => path);

  let stop;
  const stopped = new Promise((_, reject) => { stop = () => reject(failure('SUBTREE_COLLECT_ABORTED')); });
  stopped.catch(() => {});
  if (signal.aborted) stop();
  else signal.addEventListener('abort', stop, { once: true });
  let subtree;
  try {
    const data = await Promise.race([stopped, Promise.all(paths.map(async path => {
      try { return await readTile(path); } catch (cause) { throw failure('SUBTREE_COLLECT_TILE', { path, cause }); }
    }))]);
    subtree = subtreeProofFromTiles({ size, root }, start, end, new Map(paths.map((path, index) => [path, data[index]])));
  } finally { signal.removeEventListener('abort', stop); }
  requireValue(subtree.proof.length <= maxProofHashes, 'SUBTREE_COLLECT_PROOF_LIMIT');

  async function ask({ key, url }) {
    if (url === undefined) throw failure('WITNESS_NO_URL');
    let prefix;
    try { prefix = strictUtf8.decode(Buffer.from(url, 'latin1')); } catch { throw failure('WITNESS_URL'); }
    // The request has exactly one signature, the line of the key that is asked.
    const line = checkpoint.signatures.find(item => item.name === key.name && item.keyID.equals(key.keyID));
    if (!line) throw failure('WITNESS_NO_LINE');
    const text = encodeSubtreeRequest({ ...subtree, checkpoint:
      `${checkpoint.body}\n\u2014 ${line.name} ${Buffer.concat([line.keyID, line.signature]).toString('base64')}\n` });
    // The client verifies the line at this time before it sends, and the response under
    // the same key, origin, range and root.
    const at = now();
    try { return await postSignSubtree(prefix, text, { name: key.name, publicKey: key.publicKey, at, maxFutureSkew }, { signal }); } catch (error) {
      if (error !== signal.reason && error?.code === 'SUBTREE_HTTP_URL') throw failure('WITNESS_URL');
      if (error !== signal.reason && typeof error?.code === 'string' && /^(SUBTREE|CHECKPOINT)_/.test(error.code)) throw error;
      throw failure(signal.aborted ? 'WITNESS_ABORTED' : 'WITNESS_NETWORK');
    }
  }
  const settled = await Promise.allSettled(admitted.witnesses.map(ask));
  const signatures = [], counted = [], witnesses = [];
  for (const [index, { value, reason }] of settled.entries()) {
    const witness = admitted.witnesses[index], report = keyReport(witness);
    if (reason !== undefined) {
      if (typeof reason?.code !== 'string' || reason.code.startsWith('SUBTREE_COLLECT_')) throw reason;
      // The status alone does not say whether the witness lacks this call or the origin.
      witnesses.push({ ...report, result: reason.code, ...(reason.status === undefined ? {} : { status: reason.status }) });
      continue;
    }
    witnesses.push({ ...report, result: 'SIGNED' });
    signatures.push({ ...report, signature: value });
    counted.push(witness.name);
  }
  return { subtree: { origin, start, end, root: Buffer.from(subtree.root) }, ...tally(admitted, signatures, counted), witnesses };
}

// Checks signatures of a subtree under the keys of the reader's own policy, without tiles
// or a checkpoint. It does not show that the root belongs to a checkpoint or that a log
// signed one. Each signature names its key by `keyName` and `keyIDHex`. As in a signed
// note, a listed key whose signature fails is an error and an unknown key is not counted.
export function verifySubtreeSignatures(subtree, signatures, policy) {
  const admitted = admittedPolicy(policy);
  requireValue(plain(subtree), 'SUBTREE_SIGNATURES_INPUT');
  const { origin, start, end } = subtree, root = copyBytes(subtree.root, 32);
  requireValue(typeof start === 'bigint' && typeof end === 'bigint' && root, 'SUBTREE_SIGNATURES_INPUT');
  requireValue(admitted.logs.some(({ key }) => key.name === origin), 'SUBTREE_SIGNATURES_ORIGIN');
  subtreeInput({ name: origin, origin, start, end, root });
  requireValue(!utilTypes.isProxy(signatures) && Array.isArray(signatures), 'SUBTREE_SIGNATURES_INPUT');
  const count = signatures.length;
  requireValue(count <= maxSignatures, 'SUBTREE_SIGNATURES_LIMIT');
  const byKey = new Map();
  for (const item of copyOwnSlots(signatures, count, 'SUBTREE_SIGNATURES_INPUT')) {
    requireValue(plain(item), 'SUBTREE_SIGNATURES_INPUT');
    const { keyName, keyIDHex, signature } = item;
    requireValue(typeof keyName === 'string' && typeof keyIDHex === 'string' && /^[0-9a-f]{8}$/.test(keyIDHex), 'SUBTREE_SIGNATURES_INPUT');
    const id = `${keyIDHex} ${keyName}`;
    requireValue(!byKey.has(id), 'SUBTREE_SIGNATURES_DUPLICATE');
    byKey.set(id, { keyName, keyIDHex, signature });
  }
  const verified = [], counted = [];
  for (const witness of admitted.witnesses) {
    const { key } = witness, report = keyReport(witness), id = `${report.keyIDHex} ${key.name}`;
    if (!byKey.has(id)) continue;
    const mlDsa87 = key.algorithm === 'ml-dsa-87', signature = copyBytes(byKey.get(id).signature, mlDsa87 ? 4627 : 2420);
    requireValue(signature && (mlDsa87 ? verifyCosignature : verifyMlDsa44Cosignature)(
      { name: key.name, origin, start, end, root, timestamp: 0n }, signature, key.publicKey), 'SUBTREE_SIGNATURE', { keyName: key.name, keyIDHex: report.keyIDHex });
    byKey.delete(id);
    verified.push(report);
    counted.push(witness.name);
  }
  return { ...tally(admitted, verified, counted), notListed: [...byKey.values()].map(({ keyName, keyIDHex }) => ({ keyName, keyIDHex })) };
}
