// Runs the cases of vectors/time-limits-each-line.json. A case selects a base and gives the
// time and the limits of one call. A limit that a case does not have is not passed on.
// Used by the vector builder and the Node test only.
import { createServer } from 'node:http';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { noteOf as buildNote, treeOf } from './checkpoint-follow-fixtures.mjs';
import { postSignSubtree } from './client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { policyOf } from './subtree-collect-fixtures.mjs';
import { entries, publicKey, requestOf } from './subtree-previous-key-fixtures.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { namesOf } from './tlog-publish-fixtures.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const limitsOf = ({ maxFutureSkew, maxAge }) => ({ ...(maxFutureSkew !== undefined && { maxFutureSkew }), ...(maxAge !== undefined && { maxAge }) });
const noteOf = (vector, lines) => buildNote(vector, { checkpoint: vector.lines[lines[0]].checkpoint, lines });
const keyOf = (vector, id) => ({ name: vector.keys[id].name, publicKey: publicKey(vector.keys[id].spkiHex) });
const codeOf = error => { if (typeof error.code !== 'string') throw error; return error.code; };
const signal = () => AbortSignal.timeout(30000);
const signatureOf = (vector, id) => vector.signatures[id].base64;
const results = list => list.map(({ result }) => result);
const subtree = { start: 8n, end: 13n };

// One loopback server. The first part of a path is the name of an address, and `answer`
// gives the body for that name.
async function withServer(answer, run) {
  const requests = [];
  const server = createServer((request, response) => {
    request.resume();
    request.on('end', () => { requests.push(request.url); response.end(answer(request.url.split('/')[1])); });
  });
  await listen(server);
  try { return await run(id => `http://127.0.0.1:${server.address().port}/${id}`, requests); } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

const runners = {
  verifyCheckpointPolicy(vector, base, item) {
    try {
      const { witnesses, notCounted } = verifyCheckpointPolicy(noteOf(vector, base.lines), policyOf(vector, base.policy), { at: item.at, ...limitsOf(item) });
      return { expected: 'MET', counted: witnesses.map(({ name }) => name.toString()), notCounted: notCounted.map(({ name, reason }) => [name.toString(), reason]) };
    } catch (error) { return { expected: codeOf(error) }; }
  },
  getMonitorCheckpoint: (vector, base, item) => withServer(() => noteOf(vector, base.lines), async address => {
    try {
      const { status } = await getMonitorCheckpoint(`${address('w1')}/`, vector.keys.log1.name, { ...keyOf(vector, 'w1'), at: item.at, ...limitsOf(item) }, ['log1', 'log2', 'log3'].map(id => keyOf(vector, id)));
      return { expected: `HTTP_${status}` };
    } catch (error) { return { expected: codeOf(error) }; }
  }),
  async compareCheckpoints(vector, base, item) {
    const { result, stored, received } = await compareCheckpoints(noteOf(vector, base.stored), noteOf(vector, base.received), policyOf(vector, base.policy),
      { at: item.at, ...limitsOf(item), readTile: () => { throw new Error('no tile is needed'); } });
    return { expected: result, stored: stored.policy, received: received.policy };
  },
  collectSubtreeSignatures: (vector, base, item) => withServer(id => signatureOf(vector, base.signatures[id]) + '\n', async (address, requests) => {
    const { witnesses, quorumMet } = await collectSubtreeSignatures(noteOf(vector, base.lines), policyOf(vector, base.policy, address),
      { ...subtree, clock: () => item.at, ...limitsOf(item), readTile: async path => treeOf(vector, 'main').read(path), signal: signal() });
    return { expected: 'COLLECTED', requests: requests.length, witnesses: results(witnesses), quorumMet };
  }),
  // `replies` has the lines that each address returns.
  collectWitnessLines: (vector, base, item) => withServer(id => base.replies[id].map(line => vector.lines[line].text).join(''), async (address, requests) => {
    const { note, quorumMet, witnesses } = await collectWitnessLines(noteOf(vector, base.lines), policyOf(vector, base.policy, address),
      { clock: () => item.at, ...limitsOf(item), ...(base.keepLines && { keepLines: true }), readTile: async path => treeOf(vector, 'main').read(path), signal: signal() });
    return { expected: quorumMet ? 'QUORUM_MET' : 'QUORUM_NOT_MET', requests: requests.length, witnesses: results(witnesses), final: namesOf(vector, note) };
  }),
  compareWitnessViews: (vector, base, item) => withServer(id => noteOf(vector, base.views[id]), async address => {
    const readTile = async (path, { size }) => treeOf(vector, Object.keys(vector.checkpoints).find(id => vector.checkpoints[id].size === size.toString())).read(path);
    const { result, witnesses, newest } = await compareWitnessViews(noteOf(vector, base.stored), policyOf(vector, base.policy),
      { prefixes: new Map(Object.keys(base.views).map(id => [id, `${address(id)}/`])), clock: () => item.at, ...limitsOf(item), readTile, signal: signal() });
    return { expected: result, witnesses: results(witnesses), newest: newest && { source: newest.source === null ? 'stored' : newest.source.toString(), policy: newest.policy } };
  }),
  // The store refuses the first `conflicts` writes, as it does after a write of another process.
  async publishCheckpoint(vector, base, item) {
    let text = base.stored && noteOf(vector, base.stored), reads = 0, replaces = 0;
    const store = { read: async () => { reads++; return text; }, replace: async (previous, next) => {
      if (++replaces <= (base.conflicts ?? 0)) return false;
      text = next;
      return true;
    } };
    const common = () => ({ reads, replaces, final: text && namesOf(vector, text) });
    try {
      const { published, quorumMet } = await publishForCase(item.id, noteOf(vector, base.lines), policyOf(vector, base.policy), { clock: () => item.at, ...limitsOf(item) }, store);
      return { expected: published ? 'PUBLISHED' : 'KEPT', quorumMet, ...common() };
    } catch (error) { return { expected: codeOf(error), ...common() }; }
  },
  processSignSubtree(vector, base, item) {
    const status = {}, calls = {};
    for (const [entry, run] of Object.entries(entries)) {
      calls[entry] = 0;
      const sign = () => { calls[entry]++; return Buffer.from(signatureOf(vector, 'w1'), 'base64'); };
      status[entry] = run(requestOf(vector, { checkpoint: 'main', line: base.line, start: 8, end: 13 }),
        { ...keyOf(vector, 'w1'), at: item.at, ...limitsOf(item), originKnown: () => true, sign }).status;
    }
    return { expected: status.text === status.bytes ? `HTTP_${status.text}` : 'ENTRIES_DIFFER', status, calls };
  },
  postSignSubtree: (vector, base, item) => withServer(id => signatureOf(vector, id) + '\n', async (address, requests) => {
    let expected = 'SIGNED';
    try {
      await postSignSubtree(address('w1'), requestOf(vector, { checkpoint: 'main', line: base.line, start: 8, end: 13 }), { ...keyOf(vector, 'w1'), at: item.at, ...limitsOf(item) });
    } catch (error) { expected = codeOf(error); }
    return { expected, requests: requests.length };
  }),
  postAddCheckpoint: (vector, base, item) => withServer(() => vector.lines[base.reply].text, async (address, requests) => {
    let expected;
    try {
      expected = `HTTP_${(await postAddCheckpoint(address('w1'), `old 0\n\n${noteOf(vector, base.lines)}`, { ...keyOf(vector, 'w1'), at: item.at, ...limitsOf(item) })).status}`;
    } catch (error) { expected = codeOf(error); }
    return { expected, requests: requests.length };
  }),
};
export const runCase = async (vector, item) => runners[vector.bases[item.base].function](vector, vector.bases[item.base], item);
