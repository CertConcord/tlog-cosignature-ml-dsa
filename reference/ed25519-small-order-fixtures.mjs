// Runs the cases of vectors/ed25519-small-order.json. The Ed25519 test signatures are made in
// memory from fixed public scalars, and the ML-DSA keys are new in each process. The vectors
// have only the parameters and results. Used by the vector builder and the Node test only.
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { logSignatureStatus, processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey, signedNoteKeyID } from './c2sp-key-id.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { emptyTreeHash } from './consistency.mjs';
import { mlDsa87KeyID, snapshotEd25519LogKey, subtreeInput } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy, parseVerifierKey, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof, tlogLeafHash, verifyTlogProof } from './tlog-proof.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { appendEntries, inclusionProofFromTiles, requiredAppendFiles, requiredTiles } from './tlog-tiles.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { witnessFaults } from './witness-faults.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

// Ed25519 in affine coordinates, only for these tests.
const p = 2n ** 255n - 19n, L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (value, m = p) => ((value % m) + m) % m;
const power = (base, exponent) => {
  let result = 1n;
  for (base = mod(base); exponent > 0n; exponent >>= 1n) { if (exponent & 1n) result = result * base % p; base = base * base % p; }
  return result;
};
const inverse = value => power(value, p - 2n), d = mod(-121665n * inverse(121666n)), rootOfMinusOne = power(2n, (p - 1n) / 4n);
const add = ([x1, y1], [x2, y2]) => {
  const t = mod(d * x1 * x2 * y1 * y2);
  return [mod((x1 * y2 + y1 * x2) * inverse(1n + t)), mod((y1 * y2 + x1 * x2) * inverse(1n - t))];
};
const multiply = (k, point) => {
  let result = [0n, 1n];
  for (; k > 0n; k >>= 1n) { if (k & 1n) result = add(result, point); point = add(point, point); }
  return result;
};
const little = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex').reverse();
const number = bytes => BigInt(`0x${Buffer.from(bytes).reverse().toString('hex')}`);
const encode = ([x, y]) => little(y | (x & 1n) << 255n);
// The point with this y and an even x.
const evenPoint = y => {
  const x2 = mod((y * y - 1n) * inverse(d * y * y + 1n));
  let x = power(x2, (p + 3n) / 8n);
  if (mod(x * x) !== x2) x = mod(x * rootOfMinusOne);
  if (mod(x * x) !== x2) throw new Error('no point');
  return [x & 1n ? p - x : x, y];
};
const base = evenPoint(mod(4n * inverse(5n)));
// L times the point with y = 3 has order 8. The value is computed, so an error in the constants
// of extension.mjs is not repeated here.
const orderEight = multiply(L, evenPoint(3n));
if (multiply(4n, orderEight)[1] !== p - 1n) throw new Error('not a point of order 8');
export const torsion = index => multiply(BigInt(index), orderEight);
export const encodeTorsion = index => encode(torsion(index));

const sha512 = (...parts) => createHash('sha512').update(Buffer.concat(parts)).digest();
const scalars = new Map(), points = new Map();
const scalarOf = label => {
  if (label === null) return 0n;
  if (!scalars.has(label)) scalars.set(label, number(sha512(Buffer.from(label))) % L);
  return scalars.get(label);
};
// `{ label, torsion }` is scalar(label) * B + torsion * T, and `{ hex }` gives the 32 bytes.
const bytesOf = ({ label = null, torsion: index = 0, hex }) => {
  if (hex !== undefined) return Buffer.from(hex, 'hex');
  const id = `${label} ${index}`;
  if (!points.has(id)) points.set(id, encode(add(multiply(scalarOf(label), base), torsion(index))));
  return points.get(id);
};
export function challenge(key, R, message) { return number(sha512(bytesOf(R), bytesOf(key), message)) % L; }
export function signEd25519(key, R, message) {
  const S = (scalarOf(R.label ?? null) + challenge(key, R, message) * scalarOf(key.label ?? null)) % L;
  return Buffer.concat([bytesOf(R), little(S)]);
}

export const origin = 'log.example/small-order', at = 1700000000;
const witnessName = 'witness.example/small-order', secondName = 'witness.example/second';
const ed25519Key = key => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), bytesOf(key)]), format: 'der', type: 'spki' });
const ed25519ID = key => signedNoteKeyID(origin, Buffer.from([1]), bytesOf(key));
const ed25519VerifierKey = key => `${origin}+${ed25519ID(key).toString('hex')}+${Buffer.concat([Buffer.from([1]), bytesOf(key)]).toString('base64')}`;
const sha256 = text => createHash('sha256').update(text).digest();
const lineText = (name, id, signature) => `\u2014 ${name} ${Buffer.concat([id, signature]).toString('base64')}\n`;
const code = async run => {
  try { return await run(); } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    return error.code + (error.fault ? ` ${error.fault}` : '');
  }
};

// Made at the first use, because no module of this directory makes a key when it is loaded.
const mlDsa = () => {
  let pair;
  const made = () => pair ??= generateKeyPairSync('ml-dsa-87');
  return { get publicKey() { return made().publicKey; }, get privateKey() { return made().privateKey; } };
};
const witness = mlDsa(), secondWitness = mlDsa(), logMlDsa = mlDsa();
const signMlDsa = ({ privateKey }) => input => sign(null, input, { key: privateKey, context: Buffer.alloc(0) });
const listed = { first: { label: 'small-order first log key' }, second: { label: 'small-order second log key' } };
const nonce = { label: 'small-order nonce' }, zero = { label: null };
const flip = bytes => { const copy = Buffer.from(bytes); copy[copy.length - 1 - 31] ^= 1; return copy; };
const bodyOf = ({ size, root, extension = '' }) => `${origin}\n${size}\n${root.toString('base64')}\n${extension}`;
const mlDsaLine = (name, id, pair, { size, root }, change, timestamp = BigInt(at)) => {
  const signature = signMlDsa(pair)(subtreeInput({ name, origin, start: 0n, end: size, root, timestamp })), time = Buffer.alloc(8);
  time.writeBigUInt64BE(timestamp);
  return lineText(name, id, Buffer.concat([time, change(signature)]));
};
const same = value => value;
const lines = {
  smallR: tree => lineText(origin, ed25519ID(listed.first), signEd25519(listed.first, zero, Buffer.from(bodyOf(tree)))),
  changedBit: tree => lineText(origin, ed25519ID(listed.first), flip(signEd25519(listed.first, nonce, Buffer.from(bodyOf(tree))))),
  good: tree => lineText(origin, ed25519ID(listed.second), signEd25519(listed.second, nonce, Buffer.from(bodyOf(tree)))),
  mlDsa: tree => mlDsaLine(origin, mlDsa87C2spKeyID(origin, logMlDsa.publicKey), logMlDsa, tree, same),
  changedMlDsaBit: tree => mlDsaLine(origin, mlDsa87C2spKeyID(origin, logMlDsa.publicKey), logMlDsa, tree, flip),
  witness: tree => mlDsaLine(witnessName, mlDsa87KeyID(witnessName, witness.publicKey), witness, tree, same),
  secondWitness: tree => mlDsaLine(secondName, mlDsa87KeyID(secondName, secondWitness.publicKey), secondWitness, tree, same),
  changedWitnessBit: tree => mlDsaLine(witnessName, mlDsa87KeyID(witnessName, witness.publicKey), witness, tree, flip),
};
const noteOf = (tree, ids) => `${bodyOf(tree)}\n${ids.map(id => lines[id](tree)).join('')}`;
const policyOf = (quorum = 'none', url = 'http://127.0.0.1:1') => parseTlogPolicy(Buffer.from([
  `log ${ed25519VerifierKey(listed.first)}`, `log ${ed25519VerifierKey(listed.second)}`, `log ${mlDsa87C2spVerifierKey(origin, logMlDsa.publicKey)}`,
  `witness w ${mlDsa87WitnessVerifierKey(witnessName, witness.publicKey)} ${url}`,
  `witness second ${mlDsa87WitnessVerifierKey(secondName, secondWitness.publicKey)}`, 'group either any w second', `quorum ${quorum}`, ''].join('\n')));

// Trees of 3 and 5 entries of one log, and another tree of 3 entries.
const entry = (who, index) => Buffer.from(`${who} ${index}`);
function grow(state, files, who, count) {
  const { tiles, bundles } = requiredAppendFiles(state.size);
  const next = appendEntries(state, Array.from({ length: count }, (_, index) => entry(who, Number(state.size) + index)),
    new Map([...tiles, ...bundles].map(({ path }) => [path, files.get(path)])));
  for (const { path, bytes } of next.files) files.set(path, bytes);
  return next;
}
const files = new Map(), start = { size: 0n, root: emptyTreeHash };
const small = grow(start, files, 'entry', 3), large = grow(small, files, 'entry', 2), other = grow(start, new Map(), 'other', 3);
const readTile = async path => files.get(path) ?? null;
const pick = ({ size, root }) => ({ size, root, files: [] });

async function withServer(answer, run) {
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    const { status = 200, body = '' } = await answer(Buffer.concat(parts));
    response.writeHead(status).end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return await run(`http://127.0.0.1:${server.address().port}`); } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
const store = (stored = null) => ({
  writes: [],
  read: async () => stored,
  async replace(previous, next) { if (stored !== previous) return false; this.writes.push(next); stored = next; return true; },
});
const witnessSettings = logKeys => ({ name: witnessName, publicKey: witness.publicKey, at, clock: () => at, logKeys: () => logKeys,
  latest: () => ({ size: 0n, timestamp: 0n }), sign: signMlDsa(witness) });
const admittedKeys = () => [...Object.values(listed).map(key => ({ name: origin, publicKey: ed25519Key(key) })), { name: origin, publicKey: logMlDsa.publicKey }];
const recordStore = () => {
  let record = null;
  return { read: () => record, replace: async (_, previous, next) => { record = next; return true; }, publish: async () => true };
};

// The places that admit a log key. The note is signed with this key if it is not of small order.
export async function admissions(key, n) {
  const tree = { size: 1n, root: sha256(`small-order ${n}`) }, body = bodyOf(tree), publicKey = ed25519Key(key);
  const R = key.hex === undefined ? nonce : zero;
  const note = `${body}\n${lineText(origin, ed25519ID(key), signEd25519(key, R, Buffer.from(body)))}`, unsigned = noteOf(tree, ['good']);
  const own = lines.witness(tree), logKeys = [{ name: origin, publicKey }];
  const parsed = text => ({ origin, body, size: tree.size, root: tree.root, signatures: text.split('\n\n')[1].split(/(?<=\n)/).map(line => {
    const [, name, value] = line.trimEnd().split(' '), bytes = Buffer.from(value, 'base64');
    return { name, keyID: bytes.subarray(0, 4), signature: bytes.subarray(4) };
  }) });
  let requests = 0;
  const vkey = ed25519VerifierKey(key), settings = witnessSettings(logKeys);
  return {
    parseVerifierKey: await code(() => parseVerifierKey(vkey, 'log').algorithm),
    parseTlogPolicy: await code(() => { parseTlogPolicy(Buffer.from(`log ${vkey}\nquorum none\n`)); return 'PARSED'; }),
    snapshotEd25519LogKey: await code(() => snapshotEd25519LogKey(publicKey).asymmetricKeyType),
    processAddCheckpoint: await code(() => processAddCheckpoint(`old 0\n\n${note}`, settings).status),
    getMonitorCheckpoint: await withServer(() => { requests++; return { body: note + own }; }, address =>
      code(async () => (await getMonitorCheckpoint(address, origin, settings, logKeys)).status)),
    requests,
    logSignatureStatus: await code(() => logSignatureStatus(parsed(note), logKeys, { at }).status),
    logSignatureStatusWithoutLine: await code(() => logSignatureStatus(parsed(unsigned), logKeys, { at }).status),
    checkWitnessState: await code(async () => (await checkWitnessState(null, [note + own], settings, { readTile })).result),
    checkWitnessStateWithoutWitnessLine: await code(async () => (await checkWitnessState(null, [note], settings, { readTile })).result),
  };
}

// One signature by a key that is admitted, at the two places that verify Ed25519.
export const signedTree = n => ({ size: 1n, root: sha256(`small-order ${n}`) });
export const signedBody = n => Buffer.from(bodyOf(signedTree(n)));
export async function signature({ key, R, n, changed = false }) {
  const body = signedBody(n), made = signEd25519(key, R, body), value = changed ? flip(made) : made, { size, root } = signedTree(n);
  const note = `${body}\n${lineText(origin, ed25519ID(key), value)}`;
  const checkpoint = { origin, body: body.toString(), size, root, signatures: [{ name: origin, keyID: ed25519ID(key), signature: value }] };
  return {
    logSignatureStatus: await code(() => logSignatureStatus(checkpoint, [{ name: origin, publicKey: ed25519Key(key) }], { at }).status),
    compareCheckpoints: await code(async () => (await compareCheckpoints(note, note, parseTlogPolicy(Buffer.from(`log ${ed25519VerifierKey(key)}\nquorum none\n`)), { at, readTile })).result),
  };
}

const status = ({ status: value }) => value;
const abort = () => new AbortController().signal;
const treeText = ({ size, root }) => `${size} ${root.equals(large.root) ? 'large' : root.equals(small.root) ? 'small' : root.equals(other.root) ? 'other' : 'unknown'}`;
// Each public entry that verifies a log line. `ids` are the log lines of the checkpoint.
const entries = {
  logSignatureStatus: ids => {
    const signatures = ids.map(id => lines[id](small)).map(line => { const bytes = Buffer.from(line.trimEnd().split(' ')[2], 'base64'); return { name: origin, keyID: bytes.subarray(0, 4), signature: bytes.subarray(4) }; });
    return logSignatureStatus({ origin, body: bodyOf(small), size: small.size, root: small.root, signatures }, admittedKeys(), { at }).status;
  },
  processAddCheckpoint: ids => status(processAddCheckpoint(`old 0\n\n${noteOf(small, ids)}`, witnessSettings(admittedKeys()))),
  processAddCheckpointBytes: ids => status(processAddCheckpointBytes(Buffer.from(`old 0\n\n${noteOf(small, ids)}`), witnessSettings(admittedKeys()))),
  commitAddCheckpoint: async ids => status(await commitAddCheckpoint(Buffer.from(`old 0\n\n${noteOf(small, ids)}`), witnessSettings(admittedKeys()), recordStore())),
  commitThenSign: async ids => status(await commitThenSign(Buffer.from(`old 0\n\n${noteOf(small, ids)}`), witnessSettings(admittedKeys()), recordStore())),
  getMonitorCheckpoint: ids => withServer(() => ({ body: noteOf(small, [...ids, 'witness']) }), async address =>
    status(await getMonitorCheckpoint(address, origin, witnessSettings([]), admittedKeys()))),
  verifyCheckpointPolicy: ids => { verifyCheckpointPolicy(noteOf(small, ids), policyOf(), { at }); return 'ACCEPTED'; },
  verifyTlogProof: ids => {
    const { proof } = inclusionProofFromTiles(small, 1n, new Map(requiredTiles(small.size, 1n, 2n).map(({ path }) => [path, files.get(path)])));
    const file = parseTlogProof(formatTlogProof({ index: 1n, proof, checkpoint: noteOf(small, ids) }));
    verifyTlogProof(file, tlogLeafHash(entry('entry', 1)), policyOf(), { at });
    return 'ACCEPTED';
  },
  collectWitnessLines: ids => withServer(() => ({ status: 500 }), async address => {
    await collectWitnessLines(noteOf(small, ids), policyOf('none', address), { clock: () => at, readTile, signal: abort() });
    return 'ACCEPTED';
  }),
  publishCheckpointGiven: async (ids, id) => (await publishForCase(id, noteOf(small, ids), policyOf(), { clock: () => at }, store())).published,
  publishCheckpointStored: async (ids, id) => (await publishForCase(id, noteOf(large, ['good']), policyOf(), { clock: () => at }, store(noteOf(small, ids)))).published,
  collectSubtreeSignatures: ids => withServer(() => ({ status: 500 }), async address => {
    await collectSubtreeSignatures(noteOf(small, [...ids, 'witness']), policyOf('none', address), { start: 0n, end: 2n, clock: () => at, readTile, signal: abort() });
    return 'ACCEPTED';
  }),
  compareCheckpoints: async ids => (await compareCheckpoints(noteOf(small, ids), noteOf(other, ['good']), policyOf(), { at, readTile })).result,
  verifyInconsistency: ids => { verifyInconsistency({ storedNote: noteOf(small, ids), receivedNote: noteOf(other, ['good']), computedRoot: null, proof: [] }, policyOf()); return 'ACCEPTED'; },
  compareWitnessViewsStored: ids => withServer(() => ({ body: noteOf(other, ['good', 'witness']) }), async address => (await compareWitnessViews(noteOf(small, ids), policyOf(),
    { prefixes: new Map([['w', address]]), clock: () => at, readTile, signal: abort() })).result),
  compareWitnessViewsServed: ids => withServer(() => ({ body: noteOf(other, [...ids, 'witness']) }), async address => {
    const { result, witnesses: [report] } = await compareWitnessViews(noteOf(small, ['good']), policyOf(),
      { prefixes: new Map([['w', address]]), clock: () => at, readTile, signal: abort() });
    return `${report.result} ${report.size === undefined ? 'without size' : treeText(report)}, ${result}`;
  }),
  checkLogState: async ids => (await checkLogState(pick(large), [noteOf(small, ids)], policyOf(), { readFile: readTile })).result,
  witnessFaults: ids => witnessFaults({ storedNote: noteOf(small, [...ids, 'witness']), receivedNote: noteOf(other, ['good', 'witness']), computedRoot: null, proof: [] }, policyOf()).witnesses
    .map(({ faults }) => faults.join(' ')).join(),
  // The restored record of a witness does not depend on the log lines.
  checkWitnessState: ids => witnessState(null, ids),
  checkWitnessStateOlderRecord: ids => witnessState({ origin, size: small.size, root: small.root, timestamp: 1n, monitorNote: null }, ids),
};
async function witnessState(record, ids) {
  const { result, largest, next } = await checkWitnessState(record, [noteOf(large, [...ids, 'witness'])], witnessSettings(admittedKeys()), { readTile });
  const found = next.monitorNote && ['smallR', 'changedBit', 'good', 'witness'].filter(id => {
    const line = id === 'witness' ? `\u2014 ${witnessName} ` : lines[id](large);
    return next.monitorNote.includes(line);
  }).join('+');
  return `${result} ${treeText(largest)}, next ${treeText(next)} ${next.timestamp} ${found}`;
}
export const entryNames = Object.keys(entries);
export const runEntry = ({ entry: name, lines: ids, id }) => code(() => entries[name](ids, id));

// The repair of a stored checkpoint, step by step.
const publish = async (id, note, stored, quorum) => {
  const { checkpoint, published, quorumMet } = await publishForCase(id, note, policyOf(quorum), { clock: () => at }, stored), after = await stored.read();
  return `published ${published}, quorumMet ${quorumMet}, ${checkpoint === after ? 'gives the stored note' : 'gives another note'}, ${checkpoint === note ? 'the new one' : 'not the new one'}`;
};
const logState = async (state, note) => {
  const { result, next } = await checkLogState(state, [note], policyOf(), { readFile: readTile });
  return `${result}${next ? ` next ${treeText(next)}` : ''}`;
};
const tooSmall = { size: 1n };
const repairs = {
  async log({ id, fault }) {
    const first = grow(start, new Map(), 'entry', 1), original = noteOf(small, [fault, 'witness']), repaired = noteOf(small, ['mlDsa', 'witness']);
    const stored = store(original), used = store(noteOf(large, ['good'])), steps = [];
    const step = async (name, run) => steps.push([name, String(await code(run))]);
    await step('publish a larger checkpoint before the repair', () => publish(id, noteOf(large, ['good']), stored));
    await step('writes before the repair', () => stored.writes.length);
    await step('check the original', () => logState(pick(small), original));
    await step('check the repaired note, equal state', () => logState(pick(small), repaired));
    await step('check the repaired note, larger state', () => logState(pick(large), repaired));
    await step('check the repaired note, smaller state', () => logState(pick(first), repaired));
    await step('check again after next is stored', async () => logState((await checkLogState(pick(first), [repaired], policyOf(), { readFile: readTile })).next, repaired));
    await step('check the repaired note, another tree', () => logState(pick(other), repaired));
    await step('replace after another write', () => used.replace(original, repaired));
    await step('writes after another write', () => used.writes.length);
    await step('replace', () => stored.replace(original, repaired));
    await step('stored text is the repaired note', async () => await stored.read() === repaired);
    await step('publish a smaller checkpoint', async () => `${await publish(id, noteOf({ ...tooSmall, root: first.root }, ['good']), stored)}, writes ${stored.writes.length}`);
    await step('publish a larger checkpoint', () => publish(id, noteOf(large, ['good']), stored));
    return steps;
  },
  async extension({ id, fault, repaired: ids }) {
    const tree = { ...small, extension: 'extension line\n' }, stored = store(noteOf(tree, ids)), steps = [];
    const step = async (name, run) => steps.push([name, String(await code(run))]);
    await step('publish before the repair', () => publish(id, noteOf(large, ['good']), store(noteOf(tree, [fault, 'good']))));
    await step('publish after the repair', () => publish(id, noteOf(large, ['good']), stored));
    await step('writes', () => stored.writes.length);
    return steps;
  },
  async witness({ id, quorum }) {
    const others = quorum === 'either' ? ['good', 'secondWitness'] : ['good'];
    const original = noteOf(small, [...others, 'changedWitnessBit']), repaired = noteOf(small, others), steps = [];
    const step = async (name, run) => steps.push([name, String(await code(run))]);
    await step('publish before the repair', () => publish(id, noteOf(large, ['good', 'witness']), store(original), quorum));
    await step('larger checkpoint with the line of the witness', () => publish(id, noteOf(large, ['good', 'witness']), store(repaired), quorum));
    await step('larger checkpoint without it', () => publish(id, noteOf(large, ['good']), store(repaired), quorum));
    await step('smaller checkpoint', () => publish(id, noteOf({ ...tooSmall, root: sha256('small-order') }, ['good']), store(repaired), quorum));
    const stored = store(repaired);
    await step('same tree with a new line of the witness', async () => (await publish(id, noteOf(small, ['good', 'witness']), stored, quorum)));
    await step('then a larger checkpoint without a line of the witness', () => publish(id, noteOf(large, ['good']), stored, quorum));
    await step('then a larger checkpoint with it', () => publish(id, noteOf(large, ['good', 'witness']), stored, quorum));
    return steps;
  },
  async unreadable({ id }) {
    const stored = store('not a checkpoint\n');
    return [['publish', await code(() => publish(id, noteOf(large, ['good']), stored))], ['writes', String(stored.writes.length)]];
  },
  // While the stored checkpoint has no quorum, `publish` of commitAppend writes nothing.
  async append({ id, publish: given }) {
    let state = pick(small);
    const written = new Map(files), clients = noteOf(small, ['good']), stored = store(clients), steps = [];
    const target = { read: async () => state, readFile: async path => written.get(path) ?? null,
      writeFile: async (path, bytes) => { written.set(path, bytes); return true; },
      replace: async (previous, next) => {
        if (!previous || previous.size !== state.size || !previous.root.equals(state.root)) return false;
        state = next;
        return true;
      }, ...(given && { publish: async () => false }) };
    let answer;
    const result = await code(async () => {
      try {
        answer = await commitAppend([entry('entry', 3), entry('entry', 4)], { origin, publicKey: logMlDsa.publicKey, sign: signMlDsa(logMlDsa), clock: () => at }, target);
        return `published ${answer.published}`;
      } catch (error) { throw Object.assign(error, { fault: error.entries }); }
    });
    steps.push(['commitAppend', result], ['stored state', treeText(state)], ['checkpoint for clients', await stored.read() === clients ? 'unchanged' : 'changed']);
    if (answer) {
      const own = answer.checkpoint.slice(answer.checkpoint.indexOf('\n\n') + 2);
      steps.push(['members', Object.keys(answer).sort().join(' ')], ['result', treeText(answer)],
        ['lines of the checkpoint', own.split(/(?<=\n)/).map(line => line.startsWith(`\u2014 ${origin} `) ? 'log' : 'other').join(' ')],
        ['publish it with the line of the witness', await code(() => publish(id, answer.checkpoint + lines.witness(large), stored, 'w'))]);
    }
    return steps;
  },
};
export const runSteps = item => repairs[item.repair](item);
