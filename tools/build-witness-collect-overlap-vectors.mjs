// Freeze calls of collectWitnessLines whose witness moves to other sizes between two requests.
// All signatures are ML-DSA-87, and the private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { emptyTreeHash } from '../reference/consistency.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { appendEntries } from '../reference/tlog-tiles.mjs';
import { recordTile, runCase, sha } from '../reference/witness-collect-fixtures.mjs';

const at = 1700000100, origin = 'log.example/overlap', recordPrefixAscii = 'certconcord-', recordCount = 20;
const { root, files } = appendEntries({ size: 0n, root: emptyTreeHash }, Array.from({ length: recordCount }, (_, i) => Buffer.from(`${recordPrefixAscii}${i}`)), new Map());
const vector = {
  schemaVersion: 1,
  scope: 'Collecting witness lines while the witness signs other checkpoints of the log',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  at, maxFutureSkew: 30, recordPrefixAscii, recordCount,
  checkpoints: { twenty: { origin, size: String(recordCount), rootHex: root.toString('hex') } }, keys: {}, lines: {}, cases: [],
};
assert.deepEqual(recordTile(vector), files.find(({ path }) => path === `tile/0/000.p/${recordCount}`).bytes);
for (const [id, role, name] of [['log', 'log', origin], ['w1', 'witness', 'witness.example/w1'], ['w2', 'witness', 'witness.example/w2']]) {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(recordCount), root, timestamp: BigInt(at) }), { key: privateKey, context: Buffer.alloc(0) });
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, publicKey);
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
  vector.lines[id] = { key: id, checkpoint: 'twenty', timestamp: at, text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}

// `script` has the replies of the witness: a number is the size of a 409.
const ok = id => ({ status: 200, lines: [id] }), conflict = size => ({ status: 409, body: `${size}\n` }), lost = { close: true };
const replies = (id, script) => script.map(item => item === 'ok' ? ok(id) : typeof item === 'number' ? conflict(item) : item);
const entry = id => `witness ${id} <${id}> <url:${id}>`, log = 'log <log>';
async function add(id, script, result, extra = {}, scripts = { w1: script }) {
  const ids = Object.keys(scripts);
  const definition = { id: 'witness-collect-overlap-' + id, checkpoint: 'twenty', lines: ['log'],
    policy: [log, ...ids.map(entry), ...(ids.length > 1 ? [`group q all ${ids.join(' ')}`, 'quorum q'] : [`quorum ${ids[0]}`])],
    ...extra, replies: Object.fromEntries(ids.map(name => [name, replies(name, scripts[name])])) };
  const outcome = await runCase(vector, definition);
  assert.equal(outcome.expected, result === 'ADDED' ? 'QUORUM_MET' : 'QUORUM_NOT_MET', id);
  for (const [i, name] of ids.entries()) {
    assert.equal(outcome.requests[name].length, scripts[name].length, id);
    assert.equal(outcome.witnesses[i].result, result, id);
  }
  assert.ok(outcome.tileReads.length <= 1, id);
  vector.cases.push({ ...definition, ...outcome });
}

await add('one-smaller-size', [10, 13, 'ok'], 'ADDED');
await add('two-smaller-sizes', [10, 13, 16, 'ok'], 'ADDED');
await add('three-smaller-sizes', [10, 13, 16, 18], 'WITNESS_CONFLICT');
await add('three-smaller-sizes-and-five-requests', [10, 13, 16, 18, 'ok'], 'ADDED', { attempts: 5 });
await add('two-requests', [10, 13], 'WITNESS_CONFLICT', { attempts: 2 });
await add('same-size-again', [10, 10], 'WITNESS_CONFLICT');
await add('smaller-size-reported', [10, 7], 'WITNESS_CONFLICT');
await add('zero-reported-later', [10, 0], 'WITNESS_CONFLICT');
await add('same-size-at-the-third-request', [10, 13, 13], 'WITNESS_CONFLICT');
await add('larger-size-at-the-second-request', [10, 21], 'WITNESS_AHEAD');
await add('larger-size-at-the-third-request', [10, 13, 25], 'WITNESS_AHEAD');
// Another call can collect lines for the same checkpoint.
await add('size-of-the-checkpoint', [10, 20, 'ok'], 'ADDED');
await add('size-of-the-checkpoint-twice', [20, 20], 'WITNESS_CONFLICT');
await add('reply-lost-at-the-second-request', [10, lost], 'WITNESS_NETWORK');
await add('reply-lost-at-the-third-request', [10, 13, lost], 'WITNESS_NETWORK');
await add('collection-after-a-lost-reply', [20, 'ok'], 'ADDED');
await add('proof-refused-at-the-second-request', [10, { status: 422 }], 'ADD_CHECKPOINT_HTTP_STATUS');
await add('proof-refused-at-the-third-request', [10, 13, { status: 422 }], 'ADD_CHECKPOINT_HTTP_STATUS');
await add('other-content-type-at-the-second-request', [10, { ...conflict(13), type: 'text/plain' }], 'ADD_CHECKPOINT_CONFLICT_BODY');
await add('signal-during-the-third-request', [10, 13, { silent: true, abort: true }], 'WITNESS_ABORTED');
await add('one-more-each-time', Array.from({ length: 16 }, (_, i) => i + 1), 'WITNESS_CONFLICT', { attempts: 16 });
await add('one-of-two-witnesses-is-overtaken', null, 'ADDED', {}, { w1: ['ok'], w2: [10, 13, 'ok'] });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-collect-overlap.json', import.meta.url), text);
console.log('witness-collect-overlap vectors', vector.cases.length, sha(text), text.length);
