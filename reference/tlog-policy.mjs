// Reads C2SP tlog-policy files and applies them to a checkpoint offline.
// Policy text: C2SP tlog-policy.md at 09f3e519fe79bcbdccadcf821182e3b488a14d71 (untagged).
// Nothing here opens a URL, signs, or changes a wire format. witness-collect.mjs opens witness URLs.
import { createPublicKey } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { logSignatureStatus } from './add-checkpoint.mjs';
import { MLDSA44_SIGNATURE_TYPE, MLDSA87_PRIVATE_SIGNATURE_TYPE, mlDsa44C2spKeyID, mlDsa87C2spKeyID, signedNoteKeyID } from './c2sp-key-id.mjs';
import { isSmallOrder, mlDsa87KeyID, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { c2spNameBytes } from './name.mjs';
import { isEmptyRoot } from './tlog-tiles.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code) => { if (!condition) throw failure(code); };
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const maxPolicyBytes = 1048576;
// The policy text asks for at least 32 of each.
export const maxPolicyEntries = 64;

const mlDsa87Type = Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE, 'hex');
const mlDsa44Type = Buffer.from(MLDSA44_SIGNATURE_TYPE, 'hex');
const ed25519Type = Buffer.from([0x01]);
const publicKeyOf = (prefixHex, raw) =>
  createPublicKey({ key: Buffer.concat([Buffer.from(prefixHex, 'hex'), raw]), format: 'der', type: 'spki' });
const keyTypes = [
  { algorithm: 'ed25519', type: ed25519Type, length: 32, spkiPrefix: '302a300506032b6570032100',
    keyID: { log: (name, key, raw) => signedNoteKeyID(name, ed25519Type, raw) } },
  { algorithm: 'ml-dsa-44', type: mlDsa44Type, length: 1312, spkiPrefix: '30820532300b06096086480165030403110382052100',
    keyID: { log: mlDsa44C2spKeyID, witness: mlDsa44C2spKeyID } },
  // A witness signature line carries the experimental key hint, a log line the
  // C2SP 0xff key ID. The verifier key ID must equal the ID in the lines.
  { algorithm: 'ml-dsa-87', type: mlDsa87Type, length: 2592, spkiPrefix: '30820a32300b060960864801650304031303820a2100',
    keyID: { log: mlDsa87C2spKeyID, witness: mlDsa87KeyID } },
];

function base64Bytes(text) {
  requireValue(/^[A-Za-z0-9+/]+={0,2}$/.test(text), 'VERIFIER_KEY');
  const bytes = Buffer.from(text, 'base64');
  requireValue(bytes.length > 0 && bytes.toString('base64') === text, 'VERIFIER_KEY');
  return bytes;
}

// Reads a signed-note verifier key for one role, 'log' or 'witness'. The base64
// part can contain a plus sign, so only the first two separate fields.
export function parseVerifierKey(text, role) {
  requireValue(role === 'log' || role === 'witness', 'VERIFIER_KEY_ROLE');
  requireValue(typeof text === 'string', 'VERIFIER_KEY');
  const first = text.indexOf('+'), second = text.indexOf('+', first + 1);
  requireValue(first > 0 && second > 0, 'VERIFIER_KEY');
  const name = text.slice(0, first), id = text.slice(first + 1, second);
  requireValue(c2spNameBytes(name) !== null && /^[0-9A-Fa-f]{8}$/.test(id), 'VERIFIER_KEY');
  const material = base64Bytes(text.slice(second + 1));
  const kind = keyTypes.find(item => material.subarray(0, item.type.length).equals(item.type));
  requireValue(kind && Object.hasOwn(kind.keyID, role), 'VERIFIER_KEY_UNSUPPORTED');
  const raw = material.subarray(kind.type.length);
  requireValue(raw.length === kind.length, 'VERIFIER_KEY');
  requireValue(kind.algorithm !== 'ed25519' || !isSmallOrder(raw), 'VERIFIER_KEY');
  const publicKey = publicKeyOf(kind.spkiPrefix, raw);
  const keyID = Buffer.from(kind.keyID[role](name, publicKey, raw));
  requireValue(keyID.equals(Buffer.from(id, 'hex')), 'VERIFIER_KEY_ID');
  return Object.freeze({ role, name, algorithm: kind.algorithm, keyID, publicKey });
}

function policyText(bytes) {
  requireValue(!utilTypes.isProxy(bytes) && utilTypes.isUint8Array(bytes), 'TLOG_POLICY_ENCODING');
  const length = Reflect.apply(nativeByteLength, bytes, []);
  requireValue(length > 0 && length <= maxPolicyBytes, 'TLOG_POLICY_ENCODING');
  const copy = Buffer.alloc(length);
  copy.set(new NativeUint8Array(Reflect.apply(nativeBuffer, bytes, []), Reflect.apply(nativeByteOffset, bytes, []), length));
  for (const octet of copy)
    requireValue(octet === 0x09 || octet === 0x0a || (octet >= 0x20 && octet !== 0x7f), 'TLOG_POLICY_ENCODING');
  requireValue(copy[length - 1] === 0x0a, 'TLOG_POLICY_ENCODING');
  // One character per octet: names compare as octets and are never normalized.
  return copy.toString('latin1');
}
const octets = text => Buffer.from(text, 'latin1');

function policyKey(token, role) {
  let text;
  try { text = strictUtf8.decode(octets(token)); } catch { throw failure('VERIFIER_KEY'); }
  return parseVerifierKey(text, role);
}

const parsed = new WeakMap();

// Returns a frozen summary. Verification uses the private copy made here, so a
// caller cannot alter an admitted policy through the summary.
export function parseTlogPolicy(bytes, settings = {}) {
  const { countMlDsa44 = false } = settings ?? { countMlDsa44: null };
  requireValue(typeof countMlDsa44 === 'boolean', 'TLOG_POLICY_SETTINGS');
  const lines = policyText(bytes).slice(0, -1).split('\n');
  const logs = [], witnesses = [], groups = [];
  const defined = new Set(), members = new Set();
  let quorum = null, unsupported = false;
  const readKey = (token, role) => {
    try { return policyKey(token, role); } catch (error) {
      // Report an unsupported key only when the rest of the policy is well formed.
      if (error.code !== 'VERIFIER_KEY_UNSUPPORTED') throw error;
      unsupported = true;
      return null;
    }
  };
  const define = name => {
    requireValue(name !== 'none' && !defined.has(name), 'TLOG_POLICY_NAME');
    defined.add(name);
  };
  for (const line of lines) {
    const fields = line.split(/[ \t]+/).filter(field => field !== '');
    if (fields.length === 0 || fields[0].startsWith('#')) continue;
    const [keyword, ...rest] = fields;
    if (keyword === 'log') {
      requireValue(rest.length === 1 || rest.length === 2, 'TLOG_POLICY_SYNTAX');
      requireValue(logs.length < maxPolicyEntries, 'TLOG_POLICY_LIMIT');
      logs.push({ key: readKey(rest[0], 'log'), url: rest[1] });
    } else if (keyword === 'witness') {
      requireValue(rest.length === 2 || rest.length === 3, 'TLOG_POLICY_SYNTAX');
      requireValue(witnesses.length < maxPolicyEntries, 'TLOG_POLICY_LIMIT');
      define(rest[0]);
      witnesses.push({ name: rest[0], key: readKey(rest[1], 'witness'), url: rest[2] });
    } else if (keyword === 'group') {
      requireValue(rest.length >= 3, 'TLOG_POLICY_SYNTAX');
      requireValue(groups.length < maxPolicyEntries, 'TLOG_POLICY_LIMIT');
      const [name, rule, ...listed] = rest;
      for (const member of listed) {
        requireValue(defined.has(member) && !members.has(member), 'TLOG_POLICY_NAME');
        members.add(member);
      }
      define(name);
      requireValue(rule === 'any' || rule === 'all' || /^[1-9][0-9]*$/.test(rule), 'TLOG_POLICY_THRESHOLD');
      const threshold = rule === 'any' ? 1 : rule === 'all' ? listed.length : Number(rule);
      requireValue(threshold <= listed.length, 'TLOG_POLICY_THRESHOLD');
      groups.push({ name, threshold, members: listed });
    } else if (keyword === 'quorum') {
      requireValue(rest.length === 1, 'TLOG_POLICY_SYNTAX');
      requireValue(quorum === null, 'TLOG_POLICY_QUORUM');
      requireValue(rest[0] === 'none' || defined.has(rest[0]), 'TLOG_POLICY_NAME');
      quorum = rest[0];
    } else throw failure('TLOG_POLICY_SYNTAX');
  }
  requireValue(quorum !== null, 'TLOG_POLICY_QUORUM');
  requireValue(!unsupported, 'VERIFIER_KEY_UNSUPPORTED');
  const spki = entry => entry.key.publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
  const logKeys = new Set(logs.map(spki)), witnessKeys = new Set(witnesses.map(spki));
  requireValue(logKeys.size === logs.length && witnessKeys.size === witnesses.length, 'TLOG_POLICY_DUPLICATE_KEY');
  // The policy text does not forbid one key in both roles; this component does,
  // because ML-DSA-44 log and witness signatures share one signature type.
  requireValue(![...logKeys].some(key => witnessKeys.has(key)), 'TLOG_POLICY_KEY_ROLES');
  const pairs = new Set([...logs, ...witnesses].map(({ key }) => `${key.name}+${key.keyID.toString('hex')}`));
  requireValue(pairs.size === logs.length + witnesses.length, 'TLOG_POLICY_KEY_AMBIGUOUS');

  const summaryKey = ({ key, url }) => ({ keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm,
    url: url === undefined ? null : octets(url) });
  const summary = Object.freeze({
    logs: Object.freeze(logs.map(item => Object.freeze(summaryKey(item)))),
    witnesses: Object.freeze(witnesses.map(item => Object.freeze({ name: octets(item.name), ...summaryKey(item) }))),
    groups: Object.freeze(groups.map(item => Object.freeze({ name: octets(item.name), threshold: item.threshold,
      members: Object.freeze(item.members.map(octets)) }))),
    quorum: octets(quorum),
    quorumNone: quorum === 'none',
    ...(countMlDsa44 ? { mlDsa44Counted: true } : {}),
  });
  parsed.set(summary, { logs, witnesses, groups, quorum, countMlDsa44 });
  return summary;
}

// For the modules that take a policy; not a public entry point. Returns the private copy.
export function admittedPolicy(policy) {
  const admitted = parsed.get(policy);
  requireValue(admitted, 'TLOG_POLICY');
  return admitted;
}

// A rule of this component, not of the policy format: a quorum counts ML-DSA-87
// cosignatures only, unless the reader of the policy also counts ML-DSA-44.
// For the modules that take a policy; not a public entry point.
export const canCount = ({ countMlDsa44 }, { key }) => countMlDsa44 || key.algorithm === 'ml-dsa-87';

// What a result that speaks about a quorum adds, so that a wider count does not pass unseen.
export const countedKinds = ({ countMlDsa44 }) => countMlDsa44 ? { mlDsa44Counted: true } : {};

// The names of `names` that can count. With ML-DSA-44 open every listed witness can.
function countable(admitted, names) {
  if (admitted.countMlDsa44) return new Set(names);
  const allowed = new Set(admitted.witnesses.filter(witness => canCount(admitted, witness)).map(({ name }) => name));
  return new Set([...names].filter(name => allowed.has(name)));
}

// Also for subtree-collect.mjs; not a public entry point.
export function quorumMet(admitted, counted) {
  const { groups, quorum } = admitted;
  if (quorum === 'none') return true;
  // Members are defined before their group, so one pass in file order suffices.
  const witnessed = countable(admitted, counted);
  for (const group of groups)
    if (group.members.filter(member => witnessed.has(member)).length >= group.threshold) witnessed.add(group.name);
  return witnessed.has(quorum);
}

// For witness-collect.mjs; not a public entry point. `costs` maps the names of the witnesses
// that can be used to pairs of numbers, compared by the first one first. Returns the names of
// a set that meets the quorum with the smallest sum, or null if all of them do not meet it. A
// name is a member of at most one group, so the cheapest members of each group are enough. Of
// two members with one cost, the one that the group lists first is used.
export function cheapestQuorum(admitted, costs) {
  const { groups, quorum } = admitted;
  if (quorum === 'none') return [];
  const allowed = countable(admitted, costs.keys());
  const best = new Map([...costs].filter(([name]) => allowed.has(name)).map(([name, cost]) => [name, { cost, names: [name] }]));
  for (const { name, threshold, members } of groups) {
    const used = members.map(member => best.get(member)).filter(Boolean)
      .sort(({ cost: a }, { cost: b }) => a[0] - b[0] || a[1] - b[1]).slice(0, threshold);
    if (used.length === threshold)
      best.set(name, { cost: [0, 1].map(i => used.reduce((sum, { cost }) => sum + cost[i], 0)), names: used.flatMap(({ names }) => names) });
  }
  return best.get(quorum)?.names ?? null;
}

// Applies an admitted policy to one checkpoint. Every line whose name and key ID
// match a listed key must verify. A valid witness cosignature outside the time
// window is reported in notCounted and does not refuse the checkpoint.
export function verifyCheckpointPolicy(note, policy, { at, maxFutureSkew = 30, maxAge } = {}) {
  const admitted = admittedPolicy(policy);
  const seconds = value => Number.isSafeInteger(value) && value >= 0;
  requireValue(seconds(at) && seconds(maxFutureSkew) && (maxAge === undefined || seconds(maxAge)), 'TLOG_POLICY_TIME');
  requireValue(admitted.logs.length > 0, 'TLOG_POLICY_NO_LOG');
  const checkpoint = parseCheckpointEnvelope(note);
  const { origin, size, root } = checkpoint;

  const logs = [];
  for (const { key } of admitted.logs) {
    const { status } = logSignatureStatus(checkpoint, [key], { at, maxFutureSkew });
    requireValue(status !== 'invalid', 'TLOG_POLICY_LOG_SIGNATURE');
    if (status === 'verified' && key.name === origin)
      logs.push({ keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm });
  }

  const witnesses = [], notCounted = [], counted = [];
  for (const witness of admitted.witnesses) {
    const { name, key } = witness;
    // The envelope refuses a repeated name and key ID, so at most one line matches.
    const line = checkpoint.signatures.find(item => item.name === key.name && item.keyID.equals(key.keyID));
    if (!line) continue;
    const mlDsa87 = key.algorithm === 'ml-dsa-87';
    requireValue(line.signature.length === 8 + (mlDsa87 ? 4627 : 2420), 'TLOG_POLICY_WITNESS_SIGNATURE');
    const timestamp = line.signature.readBigUInt64BE(0);
    requireValue(timestamp !== 0n, 'TLOG_POLICY_WITNESS_SIGNATURE');
    const verifyWitness = mlDsa87 ? verifyCosignature : verifyMlDsa44Cosignature;
    requireValue(verifyWitness({ name: key.name, origin, start: 0n, end: size, root, timestamp },
      Buffer.from(line.signature.subarray(8)), key.publicKey), 'TLOG_POLICY_WITNESS_SIGNATURE');
    const item = { name: octets(name), keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm, timestamp };
    if (!canCount(admitted, witness)) notCounted.push({ ...item, reason: 'ALGORITHM' });
    else if (timestamp > BigInt(at) + BigInt(maxFutureSkew)) notCounted.push({ ...item, reason: 'FUTURE' });
    else if (maxAge !== undefined && BigInt(at) - timestamp > BigInt(maxAge)) notCounted.push({ ...item, reason: 'STALE' });
    else { witnesses.push(item); counted.push(name); }
  }
  requireValue(logs.length > 0, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED');
  requireValue(size !== 0n || isEmptyRoot(root), 'TLOG_POLICY_EMPTY_ROOT');
  if (!quorumMet(admitted, counted)) throw failure('TLOG_POLICY_QUORUM_NOT_MET', { witnesses, notCounted, ...countedKinds(admitted) });
  return { origin, size, root: Buffer.from(root), quorum: octets(admitted.quorum), quorumNone: admitted.quorum === 'none',
    logs, witnesses, notCounted, ...countedKinds(admitted) };
}
