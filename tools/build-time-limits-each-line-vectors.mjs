// Freeze calls in which one line of several is at the last second of a time limit or one
// second after it. The line has each place among three log keys or three witnesses.
// All signatures are new ML-DSA-87 signatures, and their private keys are not kept.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runCase } from '../reference/time-limits-each-line-fixtures.mjs';
import { subtreeProofFromTiles, requiredTiles } from '../reference/tlog-tiles.mjs';

const origin = 'log.example/each-line', now = 1700000100;
const logs = ['log1', 'log2', 'log3'], witnesses = ['w1', 'w2', 'w3'];
const vector = {
  schemaVersion: 1,
  scope: 'The time limits maxFutureSkew and maxAge for each log key, each witness line and each attempt, and beside each other',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  recordPrefixAscii: 'certconcord-each-line-', checkpoints: {}, keys: {}, lines: {}, signatures: {}, bases: {}, cases: [],
};
for (const [id, size] of [['main', 13], ['small', 5]]) {
  vector.checkpoints[id] = { origin, size: String(size), tree: { kind: 'records', size: String(size) } };
  vector.checkpoints[id].rootHex = treeOf(vector, id).root.toString('hex');
}
const pairs = {};
for (const id of [...logs, ...witnesses]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role: logs.includes(id) ? 'log' : 'witness', name: logs.includes(id) ? origin : `witness.example/${id}`, algorithm: 'ml-dsa-87',
    spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const signed = (key, context) => sign(null, subtreeInput({ name: vector.keys[key].name, origin, ...context }), { key: pairs[key].privateKey, context: Buffer.alloc(0) });
function line(key, kind, timestamp, checkpoint = 'main') {
  const { name, role } = vector.keys[key], { size, rootHex } = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(timestamp);
  const signature = signed(key, { start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp });
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[`${key}-${kind}`] = { key, checkpoint, timestamp: String(timestamp), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}
const late = now + 1000, old = now - 86400, last = Number.MAX_SAFE_INTEGER;
for (const key of [...logs, ...witnesses]) { line(key, 'now', BigInt(now)); line(key, 'late', BigInt(late)); }
for (const key of witnesses) line(key, 'old', BigInt(old));
for (const key of ['log1', 'w1']) { line(key, 'edge', 2n ** 53n + 1n); line(key, 'beyond', 2n ** 53n + 4n); }
line('log1', 'small', BigInt(now), 'small');
const main = { size: 13n, root: Buffer.from(vector.checkpoints.main.rootHex, 'hex') };
const { root } = subtreeProofFromTiles(main, 8n, 13n, new Map(requiredTiles(13n, 8n, 13n).map(({ path }) => [path, treeOf(vector, 'main').read(path)])));
for (const key of witnesses) vector.signatures[key] = { key, checkpoint: 'main', start: '8', end: '13', base64: signed(key, { start: 8n, end: 13n, root, timestamp: 0n }).toString('base64') };

// The lines of a note are in the reverse order of the policy, so the first key has the last line.
const all = [...logs, ...witnesses];
const note = (target, keys = all) => keys.map(key => target?.startsWith(`${key}-`) ? target : `${key}-now`).reverse();
const addresses = { w1: 'a', w2: 'b', w3: 'c' };
const policy = (kind, address = key => addresses[key]) => [...logs.map(key => `log <${key}>`), ...witnesses.map(key => `witness ${key} <${key}> <url:${address(key)}>`), `group g ${kind} w1 w2 w3`, 'quorum g'];
const skews = (extra = {}, label = 'skew') => [[`${label}-29-after`, late - 30, { maxFutureSkew: 29, ...extra }], [`${label}-31-at`, late - 31, { maxFutureSkew: 31, ...extra }]];
const both = skews(), withAge = skews({ maxAge: 3600 }, 'skew-with-age');
const ages = [['age-86399-after', old + 86400, { maxAge: 86399 }], ['age-86401-at', old + 86401, { maxAge: 86401 }]];
async function add(name, base, variants) {
  if (vector.bases[name]) assert.deepEqual(vector.bases[name], base);
  vector.bases[name] = base;
  for (const [variant, at, limits] of variants) {
    const item = { id: `time-limits-each-line-${name}-${variant}`, base: name, at, ...limits };
    vector.cases.push({ ...item, ...await runCase(vector, item) });
  }
}
const apply = target => ({ function: 'verifyCheckpointPolicy', policy: policy('any'), lines: note(target) });
const monitor = target => ({ function: 'getMonitorCheckpoint', lines: note(target, [...logs, 'w1']) });
const publish = (stored, lines, conflicts) => ({ function: 'publishCheckpoint', policy: policy('all'), stored, lines, ...(conflicts && { conflicts }) });
const compare = (stored, received) => ({ function: 'compareCheckpoints', policy: policy('all'), stored: note(stored), received: note(received) });
const each = Object.fromEntries(witnesses.map(key => [addresses[key], [`${key}-now`]]));
const hold = target => ({ function: 'collectWitnessLines', policy: policy('all'), lines: note(target), keepLines: true, replies: each });
const views = (target, changes = {}) => ({ function: 'compareWitnessViews', policy: policy('all'), stored: note(),
  views: Object.fromEntries(witnesses.map(key => [key, key === target ? [changes.log ?? 'log1-now', changes.own ?? `${key}-now`] : ['log1-now', `${key}-now`]])) });

for (const key of all) {
  await add(`policy-${key}`, apply(`${key}-late`), both);
  await add(`publish-join-${key}`, publish(note(), note(`${key}-late`)), both);
}
await add('publish-stored-log1', publish(note('log1-late'), note()), both);
for (const key of logs) await add(`monitor-${key}`, monitor(`${key}-late`), both);
for (const key of witnesses) {
  const reply = witnesses.map(id => id === key ? `${id}-late` : `${id}-now`), ask = { function: 'collectWitnessLines', lines: note(undefined, logs) };
  await add(`policy-old-${key}`, apply(`${key}-old`), ages);
  await add(`collect-subtree-${key}`, { function: 'collectSubtreeSignatures', policy: policy('all'), lines: note(`${key}-late`), signatures: { a: 'w1', b: 'w2', c: 'w3' } }, both);
  await add(`collect-lines-one-address-${key}`, { ...ask, policy: policy('all', () => 's'), replies: { s: reply.toReversed() } }, both);
  await add(`collect-lines-three-addresses-${key}`, { ...ask, policy: policy('all'), replies: Object.fromEntries(witnesses.map((id, index) => [addresses[id], [reply[index]]])) }, both);
  await add(`collect-lines-held-${key}`, hold(`${key}-late`), both);
  await add(`views-log-line-from-${key}`, views(key, { log: 'log1-late' }), both);
  await add(`views-line-of-${key}`, views(key, { own: `${key}-late` }), both);
  await add(`views-old-line-of-${key}`, views(key, { own: `${key}-old` }), ages);
}
for (const conflicts of [1, 3]) for (const key of ['log1', 'w1'])
  await add(`publish-after-${conflicts}-conflict${conflicts > 1 ? 's' : ''}-${key}`, publish(null, note(`${key}-late`), conflicts), both);
// maxAge is given too, and no line is old.
for (const key of ['log1', 'w1']) {
  await add(`policy-${key}`, apply(`${key}-late`), withAge);
  await add(`monitor-${key}`, monitor(`${key}-late`), withAge);
  await add(`compare-stored-${key}`, compare(`${key}-late`), withAge);
  await add(`compare-received-${key}`, compare(undefined, `${key}-late`), withAge);
}
await add('views-log-line-from-w1', views('w1', { log: 'log1-late' }), withAge);
await add('views-line-of-w1', views('w1', { own: 'w1-late' }), withAge);
// The stored checkpoint is smaller, so the view of w1 is the newest one.
const newest = { ...views(), stored: ['log1-small'] };
newest.views.w1 = ['log1-now', 'w3-now', 'w2-late', 'w1-now'];
await add('views-newest-from-w1', newest, withAge);
// The sum of the time and the skew is above 2^53, and a sum of two JavaScript numbers is
// rounded to 2^53 for a skew of 2 and to 2^53 + 4 for a skew of 4.
for (const [kind, variants] of [['edge', [['sum-2-at', last, { maxFutureSkew: 2 }]]], ['beyond', [['sum-4-after', last, { maxFutureSkew: 4 }]]]]) {
  const own = `w1-${kind}`;
  for (const [name, base] of Object.entries({
    'monitor-log1': monitor(`log1-${kind}`), 'policy-log1': apply(`log1-${kind}`), 'monitor-w1': monitor(own), 'policy-w1': apply(own),
    'sign-subtree': { function: 'processSignSubtree', line: own }, 'post-sign-subtree': { function: 'postSignSubtree', line: own },
    'post-add-checkpoint': { function: 'postAddCheckpoint', lines: note(undefined, logs), reply: own },
    'collect-lines-held-w1': hold(own), 'publish-join-w1': publish(note(), note(own)),
  })) await add(`${name}-${kind}`, base, variants);
}

assert.equal(vector.cases.length, 128);
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/time-limits-each-line.json', import.meta.url), text);
console.log('time-limits-each-line vectors', vector.cases.length, createHash('sha256').update(text).digest('hex'), text.length);
