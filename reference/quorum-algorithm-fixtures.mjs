import assert from 'node:assert/strict';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { quorumIntersection } from './quorum-intersection.mjs';
import { collectSubtreeSignatures, verifySubtreeSignatures } from './subtree-collect.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';
import { renewTlogProof } from './tlog-proof-renewal.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { leafHash } from './tlog-tiles.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const flags = value => Object.hasOwn(value, 'mlDsa44Counted') ? { mlDsa44Counted: value.mlDsa44Counted } : {};
const names = witnesses => witnesses.map(({ name }) => name.toString('ascii'));
const reports = witnesses => witnesses.map(({ result }) => result);
const check = ({ witnesses, notCounted, ...value }) => ({
  counted: names(witnesses), notCounted: notCounted.map(({ name, reason }) => [name.toString('ascii'), reason]), ...flags(value),
});
const status = value => ({ policy: value.policy, ...flags(value) });
const url = name => `https://witness.example/${name}`;

export function checkpointBody(vector, id) {
  const { size, rootHex, extension } = vector.checkpoints[id];
  return `${vector.origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n${extension ? 'x'.repeat(extension) + '\n' : ''}`;
}

function unknownLine(index) {
  return `— unlisted.example/${index} AAAAAAA=\n`;
}

export function checkpointNote(vector, { checkpoint = 'one', lines, fill = 0 }) {
  return checkpointBody(vector, checkpoint) + '\n' + lines.map(id => vector.lines[id]).join('')
    + Array.from({ length: fill }, (_, i) => unknownLine(i)).join('');
}

function lineOrder(vector, note) {
  const known = new Map(Object.entries(vector.lines).map(([id, text]) => [text, id]));
  return note.slice(note.indexOf('\n\n') + 2).match(/[^\n]+\n/g).map(text => known.get(text) ?? text.split(' ')[1]);
}

export function policyBytes(vector, { witnessIds, groups = [], quorum }) {
  return Buffer.from([
    `log ${vector.keys.log}`,
    ...witnessIds.map(name => `witness ${name} ${vector.keys[name]} ${url(name)}`),
    ...groups,
    `quorum ${quorum}`,
  ].join('\n') + '\n');
}

export async function runCase(vector, item, mock) {
  const { call, settings, policy: policyName } = item;
  const policy = (id, options = settings) => parseTlogPolicy(item.badPolicy ? Buffer.alloc(0) : policyBytes(vector, vector.policies[id]), options);
  const note = id => checkpointNote(vector, vector.notes[id]);
  const { origin, at, maxFutureSkew } = vector;
  const leaf = Buffer.from(vector.checkpoints.one.rootHex, 'hex');
  const subtree = { origin, start: 0n, end: 1n, root: leaf };
  const signature = name => Buffer.from(vector.subtreeSignatures[name], 'base64');
  const readTile = path => {
    if (path === 'tile/0/000.p/2' && vector.notes[item.note]?.checkpoint === 'two') {
      return Buffer.concat([leaf, leafHash(Buffer.from(vector.nextRecord))]);
    }
    assert.equal(path, 'tile/0/000.p/1');
    return leaf;
  };
  const time = { at, maxFutureSkew, ...(item.maxAge === undefined ? {} : { maxAge: item.maxAge }) };
  const online = { clock: () => at, readTile, maxFutureSkew, signal: new AbortController().signal };
  const proof = id => parseTlogProof(formatTlogProof({ index: 0n, proof: [], checkpoint: note(id) }));

  const run = async () => {
    const admitted = policy(policyName);
    switch (call) {
      case 'parseTlogPolicy':
        return { expected: 'ADMITTED', witnesses: names(admitted.witnesses), quorum: admitted.quorum.toString('ascii'), ...flags(admitted) };
      case 'verifyCheckpointPolicy':
      case 'verifyTlogProof': {
        const result = call === 'verifyCheckpointPolicy' ? verifyCheckpointPolicy(note(item.note), admitted, time)
          : verifyTlogProof(proof(item.note), leaf, admitted, time);
        return { expected: 'VALID', ...check(result), ...(result.index === undefined ? {} : { index: Number(result.index) }) };
      }
      case 'renewTlogProof': {
        const { previous, renewed, file } = await renewTlogProof(proof(item.note), leaf, admitted, {
          ...time, checkpoint: note(item.next), policy: policy(item.nextPolicy), readTile,
        });
        assert.deepEqual(file, formatTlogProof({ index: 0n, proof: [], checkpoint: note(item.next) }));
        return { expected: 'RENEWED', previous: check(previous), renewed: check(renewed) };
      }
      case 'verifySubtreeSignatures':
      case 'collectSubtreeSignatures': {
        const found = call === 'verifySubtreeSignatures' ? verifySubtreeSignatures(subtree, item.signatures.map(name => {
          const key = admitted.witnesses.find(witness => witness.name.toString('ascii') === name);
          return { keyName: key.keyName, keyIDHex: key.keyIDHex, signature: signature(name) };
        }), admitted) : await collectSubtreeSignatures(note(item.note), admitted, { ...online, start: 0n, end: 1n });
        if (call === 'collectSubtreeSignatures') {
          for (const { name, signature: bytes } of found.signatures) {
            assert.ok(bytes.equals(signature(name.toString('ascii'))), 'collected signature bytes');
          }
        }
        return { expected: found.quorumMet ? 'MET' : 'NOT_MET', signatures: names(found.signatures), quorumNone: found.quorumNone,
          ...(found.witnesses && { witnesses: reports(found.witnesses) }), ...flags(found) };
      }
      case 'collectWitnessLines': {
        const found = await collectWitnessLines(note(item.note), admitted, { ...online, keepLines: item.keepLines });
        return { expected: found.quorumMet ? 'MET' : 'NOT_MET', lines: lineOrder(vector, found.note),
          verified: found.verified && check(found.verified), witnesses: reports(found.witnesses), ...flags(found) };
      }
      case 'publishCheckpoint': {
        let saved = item.stored === undefined ? null : note(item.stored);
        const store = { read: async () => saved, replace: async (previous, next) => {
          assert.equal(previous, saved);
          saved = next;
          return true;
        } };
        const found = await publishCheckpoint(note(item.note), admitted, online, store);
        assert.equal(found.checkpoint, saved);
        // The lines alone do not show which of the two bodies was stored.
        const kept = found.published ? item.note : item.stored;
        assert.ok(saved.startsWith(checkpointBody(vector, vector.notes[kept].checkpoint ?? 'one') + '\n'));
        return { expected: found.quorumMet ? 'MET' : 'NOT_MET', published: found.published,
          lines: lineOrder(vector, found.checkpoint), ...flags(found) };
      }
      case 'quorumIntersection': {
        const found = quorumIntersection(admitted);
        return { expected: 'INTERSECTION', minKeys: found.minKeys, minNames: found.minNames, quorumNone: found.quorumNone,
          first: names(found.first), second: names(found.second), common: names(found.common), ...flags(found) };
      }
      case 'compareCheckpoints': {
        const found = await compareCheckpoints(note(item.stored), note(item.note), admitted, { ...time, readTile });
        return { expected: found.result, stored: status(found.stored), received: status(found.received) };
      }
      case 'compareWitnessViews': {
        const found = await compareWitnessViews(note(item.stored), admitted, { ...online, prefixes: new Map([['a', url('a')]]) });
        return { expected: found.result, witnesses: reports(found.witnesses),
          newest: found.newest && { source: found.newest.source?.toString('ascii') ?? null, ...status(found.newest) } };
      }
      default:
        assert.fail(call);
    }
  };
  mock.method(globalThis, 'fetch', async (target, { method }) => {
    const [, id, endpoint] = new URL(target).pathname.split('/');
    if (endpoint === 'add-checkpoint' && method === 'POST' && item.responses?.includes(id)) return new Response(vector.lines[id]);
    if (endpoint === 'sign-subtree' && method === 'POST' && item.signatures?.includes(id)) return new Response(vector.subtreeSignatures[id] + '\n');
    if (call === 'compareWitnessViews' && id === 'a' && method === 'GET') return new Response(note(item.note));
    assert.fail(`Unexpected request ${method} ${target}`);
  });
  try {
    return await run();
  } catch (error) {
    if (typeof error.code !== 'string' || error.code === 'ERR_ASSERTION') throw error;
    return { expected: error.code, ...(error.part && { part: error.part }), ...(error.witnesses && check(error)) };
  }
}
