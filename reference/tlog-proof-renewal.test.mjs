import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { parseTlogProof, tlogLeafHash, verifyTlogProof } from './tlog-proof.mjs';
import { renewTlogProof } from './tlog-proof-renewal.mjs';
import { entryOf, inclusionProof, noteOf, oldFile, policyOf, renewCase, treeFor } from './tlog-proof-renewal-fixtures.mjs';
import { requiredTiles } from './tlog-tiles.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-proof-renewal.json', import.meta.url)));
const fields = ['expected', 'part', 'path', 'oldFileSha256', 'tileReads', 'fileSha256', 'previous', 'renewed', 'evidence'];
const stored = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));
const caseOf = id => vector.cases.find(item => item.id === 'tlog-proof-renewal-' + id);
const logPolicy = (...keys) => policyOf(vector, [...keys.map(key => `log <${key}>`), 'quorum none']);

for (const item of vector.cases) test(item.id, async () => {
  const { value, error, outcome } = await renewCase(vector, item);
  assert.deepEqual(outcome, stored(item));
  if (value) {
    // The new file stands alone: it verifies under the new policy, and nothing else is needed.
    const file = parseTlogProof(value.file), leaf = tlogLeafHash(entryOf(vector, item.old.checkpoint, item.old.index));
    const settings = { at: vector.at, ...(item.maxAge !== undefined && { maxAge: item.maxAge }) };
    assert.deepEqual(verifyTlogProof(file, leaf, policyOf(vector, item.newPolicy), settings), value.renewed);
    assert.equal(file.index, BigInt(item.old.index));
    assert.deepEqual(file.proof, inclusionProof(vector, item.next.checkpoint, file.index));
    assert.equal(file.checkpoint, noteOf(vector, item.next));
    assert.deepEqual(file.unauthenticatedExtra, item.old.extraHex ? Buffer.from(item.old.extraHex, 'hex') : null);
    assert.deepEqual(value.previous, verifyTlogProof(parseTlogProof(oldFile(vector, item.old)), leaf, policyOf(vector, item.policy), { at: vector.at }));
    assert.equal(new Set(outcome.tileReads).size, outcome.tileReads.length);
  } else assert.equal('evidence' in error, item.expected === 'TLOG_PROOF_RENEWAL_FORK');
});

test('evidence of a fork needs the log keys of both checkpoints', async () => {
  let forks = 0;
  for (const item of vector.cases.filter(({ expected }) => expected === 'TLOG_PROOF_RENEWAL_FORK')) {
    const { error: { evidence } } = await renewCase(vector, item), newKey = item.newPolicy[0].slice(5, -1), oldKey = item.policy[0].slice(5, -1);
    const { stored: before, received } = verifyInconsistency(evidence, logPolicy(oldKey, newKey));
    assert.deepEqual([before.size, received.size], [item.old, item.next].map(({ checkpoint }) => BigInt((vector.checkpoints[checkpoint] ?? { size: 1 }).size)));
    assert.throws(() => verifyInconsistency(evidence, logPolicy(newKey)), { code: 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', note: 'stored' });
    // The old key alone is enough if it signed the new checkpoint too.
    if (item.next.lines.length === 2) verifyInconsistency(evidence, logPolicy(oldKey));
    else assert.throws(() => verifyInconsistency(evidence, logPolicy(oldKey)), { code: 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', note: 'received' });
    // The witnesses and the quorum of the policy do not count.
    verifyInconsistency(evidence, policyOf(vector, [`log <${oldKey}>`, `log <${newKey}>`, 'witness w1 <w1>', 'quorum w1']));
    forks++;
  }
  assert.equal(forks, 10);
});

test('a new policy with both log keys can leave a file that needs the old key', async () => {
  for (const [id, key, algorithm] of [['mldsa44-line', 'log-44', 'ml-dsa-44'], ['line', 'old', 'ml-dsa-87']]) {
    const item = caseOf(`both-log-keys-and-only-the-old-${id}`), { value: { file: bytes, renewed } } = await renewCase(vector, item);
    assert.deepEqual(renewed.logs.map(log => log.algorithm), [algorithm]);
    const newKey = item.newPolicy.find(line => line.startsWith('log') && line !== `log <${key}>`);
    const proof = parseTlogProof(bytes), hash = tlogLeafHash(entryOf(vector, item.old.checkpoint, item.old.index));
    verifyTlogProof(proof, hash, logPolicy(key), { at: vector.at });
    assert.throws(() => verifyTlogProof(proof, hash, policyOf(vector, [newKey, 'quorum none']), { at: vector.at }), { code: 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED' });
  }
});

// ---- the interface, with one old file of 300 entries and a new tree of 70000
const base = caseOf('300-to-70000-entry-0'), leaf = tlogLeafHash(entryOf(vector, 'n300', 0));
const file = () => parseTlogProof(oldFile(vector, base.old));
const settings = extra => ({ checkpoint: noteOf(vector, base.next), policy: logPolicy('new'), at: vector.at, readTile: path => treeFor(vector, 'n70000').read(path), ...extra });
const renew = (extra, { proofFile = file(), leafHash = leaf, policy = logPolicy('old') } = {}) => renewTlogProof(proofFile, leafHash, policy, settings(extra));
const refused = (code, promise, more = {}) => assert.rejects(promise, error => {
  assert.equal(error.code, code);
  for (const [name, value] of Object.entries(more)) assert.equal(error[name], value, name);
  return true;
});

test('each tile is read once, and only the needed ones', async () => {
  const reads = [];
  await renew({ readTile: path => { reads.push(path); return treeFor(vector, 'n70000').read(path); } });
  const needed = new Set([...requiredTiles(70000n, 0n, 300n), ...requiredTiles(70000n, 0n, 1n)].map(({ path }) => path));
  assert.deepEqual(new Set(reads), needed);
  assert.equal(reads.length, needed.size);
});

test('a tile is asked for after the one before was given', async () => {
  let open = 0;
  const { file: bytes } = await renew({ readTile: async path => {
    assert.equal(open++, 0);
    await new Promise(resolve => setImmediate(resolve));
    open--;
    return treeFor(vector, 'n70000').read(path);
  } });
  assert.deepEqual(bytes, (await renew()).file);
});

test('settings and arguments', async () => {
  const none = { readTile: () => assert.fail('a tile was read') };
  await refused('TLOG_PROOF_RENEWAL_SETTINGS', renewTlogProof(file(), leaf, logPolicy('old')));
  for (const readTile of [undefined, null, {}]) await refused('TLOG_PROOF_RENEWAL_SETTINGS', renew({ readTile }));
  await refused('TLOG_PROOF', renew(none, { proofFile: { ...file() } }), { part: 'previous' });
  for (const leafHash of [null, leaf.subarray(1), leaf.toString('hex'), new Proxy(leaf, {})]) await refused('TLOG_PROOF_LEAF_HASH', renew(none, { leafHash }), { part: 'previous' });
  await refused('TLOG_POLICY', renew(none, { policy: { ...logPolicy('old') } }), { part: 'previous' });
  await refused('TLOG_POLICY', renew({ ...none, policy: undefined }), { part: 'renewed' });
  for (const checkpoint of [undefined, Buffer.from(noteOf(vector, base.next))]) await refused('CHECKPOINT_ENCODING', renew({ ...none, checkpoint }), { part: 'renewed' });
  await refused('TLOG_POLICY_TIME', renew({ ...none, at: undefined }), { part: 'previous' });
  await refused('TLOG_POLICY_TIME', renew({ ...none, maxAge: -1 }), { part: 'renewed' });
});

test('the clock skew applies to both checkpoints', async () => {
  const none = { readTile: () => assert.fail('a tile was read') };
  await renew({ at: vector.at - 30 });
  await refused('TLOG_POLICY_LOG_SIGNATURE', renew({ ...none, at: vector.at - 31 }), { part: 'previous' });
  await renew({ at: vector.at - 31, maxFutureSkew: 31 });
  // An Ed25519 line has no time, so here only the new checkpoint is too early.
  const item = caseOf('ed25519-same-tree');
  await refused('TLOG_POLICY_LOG_SIGNATURE', renewTlogProof(parseTlogProof(oldFile(vector, item.old)), tlogLeafHash(entryOf(vector, 'one', 0)), policyOf(vector, item.policy),
    { ...none, checkpoint: noteOf(vector, item.next), policy: policyOf(vector, item.newPolicy), at: vector.at - 31 }), { part: 'renewed' });
});

test('values of readTile', async () => {
  const read = path => treeFor(vector, 'n70000').read(path), { file: bytes } = await renew(), first = requiredTiles(70000n, 0n, 300n)[0].path;
  for (const readTile of [async path => read(path), path => new Uint8Array(read(path)), path => ({ then: resolve => resolve(read(path)) })])
    assert.deepEqual((await renew({ readTile })).file, bytes);
  // Bytes that are not in a promise are copied before any other code of the caller runs.
  const shared = Buffer.alloc(8192);
  assert.deepEqual((await renew({ readTile: path => {
    const length = read(path).copy(shared);
    queueMicrotask(() => shared.fill(0));
    return shared.subarray(0, length);
  } })).file, bytes);
  for (const value of [null, undefined, 'text', [], {}, 7]) await refused('TLOG_TILES_LENGTH', renew({ readTile: () => value }), { path: first });
  // No code of a Proxy runs.
  const trap = new Proxy({}, { get: (_, name) => assert.fail(String(name)) });
  await refused('TLOG_TILES_LENGTH', renew({ readTile: path => new Proxy(read(path), trap) }), { path: first });
  const cause = new Error('tile store');
  for (const readTile of [() => { throw cause; }, () => Promise.reject(cause)]) await refused('TLOG_PROOF_RENEWAL_TILE', renew({ readTile }), { path: first, cause, evidence: undefined });
  // After a failure no other tile is asked for.
  let calls = 0;
  await refused('TLOG_PROOF_RENEWAL_TILE', renew({ readTile: () => { calls++; throw cause; } }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls, 1);
});

test('readTile gets one argument and no object', async () => {
  await renew({ readTile(...args) { assert.equal(args.length, 1); assert.equal(this, undefined); return treeFor(vector, 'n70000').read(args[0]); } });
});

test('changes of the arguments during the call have no effect', async () => {
  const proofFile = parseTlogProof(oldFile(vector, { ...base.old, extraHex: '0102' })), leafHash = Buffer.from(leaf), options = settings();
  const { file: expected } = await renew({}, { proofFile });
  let reads = 0;
  options.readTile = path => {
    if (reads++ === 0) {
      leafHash.fill(0);
      proofFile.unauthenticatedExtra.fill(0);
      for (const name of ['checkpoint', 'policy', 'at', 'readTile']) options[name] = null;
    }
    return treeFor(vector, 'n70000').read(path);
  };
  const { file: bytes } = await renewTlogProof(proofFile, leafHash, logPolicy('old'), options);
  assert.ok(reads > 1);
  assert.deepEqual(bytes, expected);
});

test('a file that would be too large is refused', async () => {
  // Each input is within its limit. The lines of the extra key are not in a policy.
  const note = noteOf(vector, base.next) + `\u2014 other.example/key ${Buffer.alloc(750000, 1).toString('base64')}\n`;
  const extra = size => parseTlogProof(oldFile(vector, { ...base.old, extraHex: Buffer.alloc(size, 7).toString('hex') }));
  const { file: bytes } = await renew({ checkpoint: note }, { proofFile: extra(3) });
  const free = 2097152 - bytes.length, most = 3 + Math.floor(free / 4) * 3;
  assert.equal((await renew({ checkpoint: note }, { proofFile: extra(most) })).file.length, bytes.length + Math.floor(free / 4) * 4);
  await refused('TLOG_PROOF_ENCODING', renew({ checkpoint: note }, { proofFile: extra(most + 1) }));
});

test('the results share no memory with each other', async () => {
  const { file: bytes, previous, renewed } = await renew(), copy = Buffer.from(bytes), root = Buffer.from(renewed.root);
  previous.root.fill(0);
  assert.deepEqual(renewed.root, root);
  renewed.root.fill(0);
  assert.deepEqual(bytes, copy);
});
