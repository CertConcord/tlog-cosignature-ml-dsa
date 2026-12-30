import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { ed25519KeyID } from './add-checkpoint.mjs';
import { mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, subtreeInput } from './extension.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { renewTlogProof } from './tlog-proof-renewal.mjs';
import { parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { appendEntries, leafHash } from './tlog-tiles.mjs';
import { emptyTreeHash } from './consistency.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const origin = 'log.example', name = 'witness.example', at = 100;
const log = generateKeyPairSync('ed25519'), witness = generateKeyPairSync('ml-dsa-87');
const logID = ed25519KeyID(origin, log.publicKey), witnessID = mlDsa87KeyID(name, witness.publicKey);
const verifier = (name, id, publicKey) => `${name}+${id.toString('hex')}+${Buffer.concat([Buffer.from([1]), publicKey.export({ format: 'raw-public' })]).toString('base64')}`;
const logKey = verifier(origin, logID, log.publicKey);
const otherOrigin = 'other.example', otherLog = generateKeyPairSync('ed25519');
const otherID = ed25519KeyID(otherOrigin, otherLog.publicKey), otherKey = verifier(otherOrigin, otherID, otherLog.publicKey);
const witnessKey = mlDsa87WitnessVerifierKey(name, witness.publicKey);
const policy = parseTlogPolicy(Buffer.from(`log ${logKey}\nquorum none\n`));
const quorum = parseTlogPolicy(Buffer.from(`log ${logKey}\nwitness w ${witnessKey} https://witness.example/\nquorum w\n`));
const empty = createHash('sha256').digest(), wrongRoot = Buffer.alloc(32), leaf = leafHash(Buffer.from('one'));
const error = { code: 'TLOG_POLICY_EMPTY_ROOT' };
const readTile = () => assert.fail('a tile was read');
const clock = () => at;
const line = (keyName, id, payload) => `— ${keyName} ${Buffer.concat([id, payload]).toString('base64')}\n`;

function note(size, root, { badLog = false, cosigned = false, badWitness = false } = {}) {
  const body = `${origin}\n${size}\n${root.toString('base64')}\n`;
  const signature = sign(null, Buffer.from(body), log.privateKey);
  if (badLog) signature[63] ^= 1;
  const logLine = line(origin, logID, signature);
  if (!cosigned) return `${body}\n${logLine}`;
  const timestamp = Buffer.alloc(8);
  timestamp.writeBigUInt64BE(BigInt(at));
  const signed = sign(null, subtreeInput({ name, origin, end: size, root, timestamp: BigInt(at) }), witness.privateKey);
  if (badWitness) signed[0] ^= 1;
  return `${body}\n${logLine}${line(name, witnessID, Buffer.concat([timestamp, signed]))}`;
}

const wrong = note(0n, wrongRoot), one = note(1n, leaf);
const signedWrong = note(0n, wrongRoot, { cosigned: true }), signedOne = note(1n, leaf, { cosigned: true });
const proofOf = checkpoint => parseTlogProof(Buffer.from(`c2sp.org/tlog-proof@v1\nindex 0\n\n${checkpoint}`));

test('a bad log signature precedes the empty root check', () => {
  assert.throws(() => verifyCheckpointPolicy(note(0n, wrongRoot, { badLog: true }), quorum, { at }), { code: 'TLOG_POLICY_LOG_SIGNATURE' });
});

test('a bad witness signature precedes the empty root check', () => {
  const damaged = note(0n, wrongRoot, { cosigned: true, badWitness: true });
  assert.throws(() => verifyCheckpointPolicy(damaged, quorum, { at }), { code: 'TLOG_POLICY_WITNESS_SIGNATURE' });
});

test('a missing listed log signature precedes the empty root check', () => {
  const otherPolicy = parseTlogPolicy(Buffer.from(`log ${otherKey}\nquorum none\n`));
  assert.throws(() => verifyCheckpointPolicy(wrong, otherPolicy, { at }), { code: 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED' });
});

test('the empty root check precedes a missing quorum', () => {
  assert.throws(() => verifyCheckpointPolicy(wrong, quorum, { at }), error);
  assert.throws(() => verifyCheckpointPolicy(note(0n, empty), quorum, { at }), { code: 'TLOG_POLICY_QUORUM_NOT_MET' });
  assert.equal(verifyCheckpointPolicy(note(0n, empty), policy, { at }).size, 0n);
});

for (const reader of [undefined, readTile]) {
  const mode = reader ? 'with tiles' : 'without tiles';
  const settings = { clock, ...(reader ? { readTile: reader } : { largerTreeNotCompared: true }) };
  test(`first publication refuses the given wrong empty root ${mode}`, async () => {
    const store = { read: () => assert.fail('the store was read'), replace: () => assert.fail('the store was written') };
    await assert.rejects(publishCheckpoint(wrong, policy, settings, store), error);
  });

  test(`publication reports the stored wrong empty root as a fork ${mode}`, async () => {
    const store = { read: () => wrong, replace: () => assert.fail('the store was written') };
    await assert.rejects(publishCheckpoint(signedOne, quorum, settings, store), failure => {
      assert.equal(failure.code, 'TLOG_PUBLISH_FORK');
      assert.deepEqual(failure.evidence, { storedNote: wrong, receivedNote: signedOne, computedRoot: null, proof: [] });
      verifyInconsistency(failure.evidence, quorum);
      return true;
    });
  });
}

// A wrong empty root no longer reaches the comparison, so this pins that a stored checkpoint of
// another size is compared again, also if its root is the same.
test('a lost write is compared again if only the stored size changed', async () => {
  const tree = count => appendEntries({ size: 0n, root: emptyTreeHash }, Array.from({ length: count }, (_, i) => Buffer.from(`e${i}`)), new Map());
  const two = tree(2), five = tree(5), files = new Map(five.files.map(({ path, bytes }) => [path, bytes]));
  const concurrent = note(3n, two.root);
  let stored = note(2n, two.root), replacements = 0;
  const store = { read: () => stored, replace: () => { replacements++; stored = concurrent; return false; } };
  await assert.rejects(publishCheckpoint(note(5n, five.root), policy, { clock, readTile: path => files.get(path) ?? null }, store), failure => {
    assert.equal(failure.code, 'TLOG_PUBLISH_FORK');
    assert.equal(failure.evidence.storedNote, concurrent);
    return true;
  });
  assert.equal(replacements, 1);
});

test('publication checks the origin of a stored wrong empty root', async () => {
  const both = parseTlogPolicy(Buffer.from(`log ${logKey}\nlog ${otherKey}\nquorum none\n`));
  const body = `${otherOrigin}\n1\n${leaf.toString('base64')}\n`;
  const received = body + '\n' + line(otherOrigin, otherID, sign(null, Buffer.from(body), otherLog.privateKey));
  const store = { read: () => wrong, replace: () => assert.fail('the store was written') };
  await assert.rejects(publishCheckpoint(received, both, { clock, readTile }, store), { code: 'TLOG_PUBLISH_ORIGIN' });
});

test('the stored wrong empty root is reported before the quorum is looked at', async () => {
  const store = { read: () => signedWrong, replace: () => assert.fail('the store was written') };
  await assert.rejects(publishCheckpoint(one, quorum, { clock, largerTreeNotCompared: true }, store), { code: 'TLOG_PUBLISH_FORK' });
});

test('a stored wrong empty root of the same size is another root', async () => {
  const store = { read: () => wrong, replace: () => assert.fail('the store was written') };
  for (const mode of [{ largerTreeNotCompared: true }, { readTile }]) {
    await assert.rejects(publishCheckpoint(note(0n, empty), policy, { clock, ...mode }, store), failure => {
      assert.equal(failure.code, 'TLOG_PUBLISH_ROOT');
      assert.equal('evidence' in failure, false);
      return true;
    });
  }
});

test('witness collection refuses a wrong empty root before sending', async t => {
  const send = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 500 }));
  await assert.rejects(collectWitnessLines(wrong, quorum, { clock, readTile, signal: new AbortController().signal }), error);
  assert.equal(send.mock.callCount(), 0);
});

test('a proof fails on the wrong empty root before its index', () => {
  assert.throws(() => verifyTlogProof(proofOf(wrong), leaf, policy, { at }), error);
});

test('renewal names which checkpoint has the wrong empty root', async () => {
  for (const [previous, checkpoint, part] of [[wrong, one, 'previous'], [one, wrong, 'renewed']]) {
    await assert.rejects(renewTlogProof(proofOf(previous), leaf, policy, { checkpoint, policy, at, readTile }), { ...error, part });
  }
});

test('log restore keeps evidence of a wrong empty root', async () => {
  const result = await checkLogState(null, [wrong, one], policy, { readFile: readTile });
  assert.equal(result.result, 'INCONSISTENT');
  verifyInconsistency(result.conflicts[0].evidence, policy);
});

test('witness restore keeps evidence of a cosigned wrong empty root', async () => {
  const settings = { name, publicKey: witness.publicKey, logKeys: () => [{ name: origin, publicKey: log.publicKey }] };
  const result = await checkWitnessState(null, [signedWrong, signedOne], settings, { readTile });
  assert.equal(result.result, 'INCONSISTENT');
  verifyInconsistency(result.conflicts[0].evidence, quorum);
});

test('witness views keep a cosigned wrong empty root as evidence', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response(signedWrong));
  const result = await compareWitnessViews(signedOne, quorum, {
    prefixes: new Map([['w', 'https://witness.example/']]), clock, readTile, signal: new AbortController().signal,
  });
  assert.equal(result.result, 'INCONSISTENT');
  assert.equal(result.witnesses[0].result, 'VALID');
  assert.equal(result.newest, null);
  verifyInconsistency(result.evidence[0].evidence, quorum);
});
