// Freeze calls of commitAppend whose callbacks fail. All signatures are ML-DSA-87, and the private key is not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { buildTree, sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { emptyTreeHash } from '../reference/consistency.mjs';
import { subtreeInput } from '../reference/extension.mjs';
import { expectedOf, runCase, thrownValues } from '../reference/tlog-commit-publish-cause-fixtures.mjs';

const at = 1700000300, origin = 'log.example/publish-cause', { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'What the caller of an append gets when a callback fails, and when the log finds its own fork',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint', policy: 'c2spPolicy' },
  at, origin, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-', emptyRootHex: emptyTreeHash.toString('hex'), checkpoints: {},
  keys: { new: { role: 'log', name: origin, algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') } }, lines: {}, cases: [],
};
// `n` trees continue each other. A `b` tree has another entry 1, and a `c` tree another last entry.
const tree = (id, size, changed) => {
  const item = { kind: 'records', size: String(size), ...(changed && { changed }) };
  vector.checkpoints[id] = { origin, size: item.size, rootHex: buildTree(vector.recordPrefixAscii, item).root.toString('hex'), tree: item };
};
for (const size of [2, 3, 4, 5, 6, 7, 256, 300]) tree(`n${size}`, size);
for (const size of [3, 5, 9, 256]) tree(`b${size}`, size, { 1: 'other-1' });
tree('c3', 3, { 2: 'other-2' });
vector.checkpoints.elsewhere = { ...vector.checkpoints.n3, origin: 'log.example/elsewhere' };

const signatures = new Map();
for (const [id, target] of Object.entries(vector.checkpoints)) {
  const input = subtreeInput({ name: origin, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(at) });
  const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) }), stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  signatures.set(input.toString('hex'), signature);
  vector.lines[id] = { key: 'new', checkpoint: id, timestamp: at, text: `\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, publicKey), stamp, signature]).toString('base64')}\n` };
}
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');
const note = (checkpoint, more) => ({ checkpoint, lines: [checkpoint], ...more });
const COMMITTED = 'TLOG_COMMIT_PUBLISH_COMMITTED', NOTHING = 'TLOG_COMMIT_PUBLISH_NOT_COMMITTED', and = (...all) => all.join('_AND_');

async function add(id, expected, { initial = 3, calls = [2], published = null, publish }) {
  const item = { id: 'tlog-commit-publish-cause-' + id, policy: ['log <new>', 'quorum none'], initial, published,
    calls: calls.map(call => typeof call === 'number' ? { count: call } : call), publish };
  const { outcome } = await runCase(vector, item, signer);
  assert.equal(expectedOf(outcome), expected, `${id} ${JSON.stringify(outcome).slice(0, 900)}`);
  vector.cases.push({ ...item, expected, ...outcome });
}

// Every value that `publish` can throw is the cause.
for (const value of Object.keys(thrownValues)) await add(`throws-${value}`, COMMITTED, { publish: { throws: value } });
for (const value of ['error', 'undefined']) await add(`rejects-with-${value}`, COMMITTED, { publish: { rejects: value } });
await add('throws-after-no-entries', NOTHING, { calls: [0], publish: { throws: 'error' } });
await add('throws-undefined-after-no-entries', NOTHING, { calls: [0], publish: { throws: 'undefined' } });
await add('throws-at-the-first-append', COMMITTED, { initial: 0, publish: { throws: 'error' } });
// A result that is neither true nor false has no cause.
for (const value of ['one', 'text-true', 'undefined', 'null', 'object', 'promise-of-one']) await add(`returns-${value}`, COMMITTED, { publish: { returns: value } });
await add('returns-one-after-no-entries', NOTHING, { calls: [0], publish: { returns: 'one' } });
await add('returns-true', 'PUBLISHED', { publish: { returns: 'true' } });
await add('returns-false', 'KEPT', { publish: { returns: 'false' } });

// The log publishes with publishCheckpoint, as README recommends.
const own = (more = {}) => ({ publish: { checkpoint: more } });
await add('no-published-checkpoint', 'PUBLISHED', own());
await add('published-checkpoint-of-the-log', 'PUBLISHED', { published: note('n3'), ...own() });
await add('published-checkpoint-is-larger', 'KEPT', { published: note('b9'), ...own() });
await add('fork', COMMITTED, { published: note('b3'), ...own() });
await add('fork-in-the-last-entry', COMMITTED, { published: note('c3'), ...own() });
await add('fork-of-the-same-size', COMMITTED, { published: note('b5'), ...own() });
await add('fork-over-two-tiles', COMMITTED, { initial: 256, calls: [44], published: note('b256'), ...own() });
await add('fork-found-without-entries', NOTHING, { initial: 5, calls: [0], published: note('b3'), ...own() });
const tile = 'tile/0/000.p/5';
await add('tile-is-missing', COMMITTED, { published: note('n3'), ...own({ tile: { absent: tile } }) });
await add('tile-cannot-be-read', COMMITTED, { published: note('n3'), ...own({ tile: { fails: tile } }) });
await add('tile-is-changed', COMMITTED, { published: note('b3'), ...own({ tile: { flip: tile } }) });
await add('published-checkpoint-cannot-be-read', COMMITTED, { published: note('b3'), ...own({ readFails: true }) });
await add('published-checkpoint-is-damaged', COMMITTED, { published: note('n3', { damaged: true }), ...own() });
await add('published-checkpoint-of-another-log', COMMITTED, { published: note('elsewhere'), ...own() });
await add('checkpoint-cannot-be-written', COMMITTED, { published: note('n3'), ...own({ replaceFails: true }) });
// Its clock throws an error with the code of a fork.
await add('clock-of-publish-throws', COMMITTED, { published: note('n3'), ...own({ clockFails: true }) });
// The state of the fork is stored, so each later call continues it.
await add('fork-and-no-entries', and(COMMITTED, NOTHING), { calls: [2, 0], published: note('b3'), ...own() });
await add('fork-and-more-entries', and(COMMITTED, COMMITTED, COMMITTED), { calls: [2, 1, 1], published: note('b3'), ...own() });
await add('fork-without-tiles', and('PUBLISHED', 'PUBLISHED'), { calls: [2, 1], published: note('b3'), ...own({ withoutTiles: true }) });

// A call that repeats an earlier one, and one that records its state.
const lost = { count: 2, fault: { callback: 'replace', value: 'error', written: true } }, UNKNOWN = 'TLOG_COMMIT_STORE_UNKNOWN';
await add('repeat-finds-a-fork', and(UNKNOWN, COMMITTED), { calls: [lost, { count: 2, repeats: true }], published: note('b3'), ...own() });
await add('repeat-adds-and-finds-a-fork', and(UNKNOWN, COMMITTED), { calls: [{ count: 2, fault: { callback: 'replace', value: 'error' } }, { count: 2, repeats: true }], published: note('b3'), ...own() });
await add('repeat-and-publish-throws', and(UNKNOWN, COMMITTED), { calls: [lost, { count: 2, repeats: true }], publish: { throws: 'undefined' } });
await add('record-and-a-fork', COMMITTED, { calls: [{ count: 2, record: true }], published: note('b3'), ...own() });

// What the other callbacks throw is not given to the caller.
for (const [callback, code] of [['read', 'TLOG_COMMIT_READ_NOT_COMMITTED'], ['readFile', 'TLOG_COMMIT_READ_NOT_COMMITTED'], ['record', 'TLOG_COMMIT_RECORD_NOT_COMMITTED'],
  ['replace', UNKNOWN], ['writeFile', 'TLOG_COMMIT_FILE_COMMITTED'], ['sign', 'TLOG_COMMIT_SIGNER_COMMITTED'], ['clock', 'TLOG_COMMIT_CLOCK_COMMITTED']])
  await add(`${callback}-throws`, code, { calls: [{ count: 2, fault: { callback, value: 'error-with-own-members' }, ...(callback === 'record' && { record: true }) }], publish: { returns: 'true' } });
for (const value of ['frozen-error', 'text', 'null', 'undefined'])
  await add(`clock-throws-${value}`, 'TLOG_COMMIT_CLOCK_COMMITTED', { calls: [{ count: 2, fault: { callback: 'clock', value } }], publish: { returns: 'true' } });
await add('clock-throws-after-no-entries', 'TLOG_COMMIT_CLOCK_NOT_COMMITTED', { calls: [{ count: 0, fault: { callback: 'clock', value: 'frozen-error' } }], publish: { returns: 'true' } });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-commit-publish-cause.json', import.meta.url), text);
console.log('tlog-commit-publish-cause vectors', vector.cases.length, sha(text), text.length);
