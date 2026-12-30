// Runs the cases of vectors/time-limits.json. A case selects a base and gives the time and
// the limits of one call. A limit that a case does not have is not passed to the function.
// Used by the vector builder and the Node test only.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { noteOf, treeOf } from './checkpoint-follow-fixtures.mjs';
import { postSignSubtree } from './client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { policyOf } from './subtree-collect-fixtures.mjs';
import { entries, materials, publicKey, requestOf, settingsOf } from './subtree-previous-key-fixtures.mjs';
import { verifyCheckpointPolicy } from './tlog-policy.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { namesOf, noteOf as publishedNote } from './tlog-publish-fixtures.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { compareWitnessViews } from './witness-views.mjs';

export const sourcePaths = ['vectors/subtree-collect.json', 'vectors/subtree-previous-key.json', 'vectors/tlog-publish.json', 'vectors/witness-views.json'];
const files = sourcePaths.map(path => readFileSync(new URL(`../${path}`, import.meta.url)));
export const sourceVectors = Object.fromEntries(sourcePaths.map((path, index) => [path, createHash('sha256').update(files[index]).digest('hex')]));
const [, previousKey, published, views] = files.map(bytes => JSON.parse(bytes));
const subtrees = materials(previousKey);

const limitsOf = ({ maxFutureSkew, maxAge }) => ({ ...(maxFutureSkew !== undefined && { maxFutureSkew }), ...(maxAge !== undefined && { maxAge }) });
const witnessOf = ({ name, spkiHex }, item) => ({ name, publicKey: publicKey(spkiHex), at: item.at, ...limitsOf(item) });
const names = list => list.map(({ name }) => name.toString());
const codeOf = error => { if (typeof error.code !== 'string') throw error; return error.code; };
const signal = () => AbortSignal.timeout(30000);
const readFrom = (vector, checkpoint, reads) => async path => { reads.push(path); return Buffer.from(treeOf(vector, checkpoint).read(path)); };

// One loopback server. `answer` gives the body for the text of a request.
async function withServer(answer, run) {
  const requests = [];
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    requests.push(Buffer.concat(parts).toString());
    response.writeHead(200).end(answer(requests.at(-1)));
  });
  await listen(server);
  try { return await run(`http://127.0.0.1:${server.address().port}`, requests); } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
const signatureText = id => subtrees.signatures[id].base64 + '\n';

const runners = {
  // Both entries of the witness. `calls` counts the calls of the current and the previous signer.
  processSignSubtree(base, item) {
    const status = {}, calls = {};
    for (const [entry, run] of Object.entries(entries)) {
      const record = { calls: [0, 0] }, { maxFutureSkew, ...settings } = settingsOf(subtrees, base, record);
      status[entry] = run(requestOf(subtrees, base), { ...settings, at: item.at, ...limitsOf(item) }).status;
      calls[entry] = record.calls;
    }
    return { expected: status.text === status.bytes ? `HTTP_${status.text}` : 'ENTRIES_DIFFER', status, calls };
  },
  postSignSubtree: (base, item) => withServer(() => signatureText(base.signature), async (prefix, requests) => {
    let expected = 'SIGNED';
    try { await postSignSubtree(prefix, requestOf(subtrees, base), witnessOf(subtrees.keys[base.key], item)); } catch (error) { expected = codeOf(error); }
    return { expected, requests: requests.length };
  }),
  // Each request has one witness line, and that line selects the signature.
  collectSubtreeSignatures: (base, item) => withServer(text => signatureText(Object.entries(base.signatures).find(([line]) => text.endsWith(subtrees.lines[line].text))[1]), async (prefix, requests) => {
    const tileReads = [], common = () => ({ requests: requests.length, tileReads: tileReads.length });
    try {
      const { witnesses, quorumMet } = await collectSubtreeSignatures(noteOf(subtrees, base.note), policyOf(subtrees, base.policy, () => prefix), { start: BigInt(base.start), end: BigInt(base.end),
        clock: () => item.at, ...limitsOf(item), readTile: readFrom(subtrees, base.note.checkpoint, tileReads), signal: signal() });
      return { expected: 'COLLECTED', ...common(), witnesses: witnesses.map(({ result }) => result), quorumMet };
    } catch (error) { return { expected: codeOf(error), ...common() }; }
  }),
  getMonitorCheckpoint: (base, item) => withServer(() => noteOf(views, base.note), async prefix => {
    const { name, spkiHex } = views.keys.log;
    try {
      const { status } = await getMonitorCheckpoint(`${prefix}/`, name, witnessOf(views.keys.w1, item), [{ name, publicKey: publicKey(spkiHex) }]);
      return { expected: `HTTP_${status}` };
    } catch (error) { return { expected: codeOf(error) }; }
  }),
  verifyCheckpointPolicy(base, item) {
    try {
      const { witnesses, notCounted } = verifyCheckpointPolicy(noteOf(views, base.note), policyOf(views, base.policy), { at: item.at, ...limitsOf(item) });
      return { expected: 'MET', counted: names(witnesses), notCounted: notCounted.map(({ name, reason }) => [name.toString(), reason]) };
    } catch (error) { return { expected: codeOf(error) }; }
  },
  async compareCheckpoints(base, item) {
    const larger = [base.stored, base.received].reduce((a, b) => BigInt(views.checkpoints[b.checkpoint].size) > BigInt(views.checkpoints[a.checkpoint].size) ? b : a);
    const { result, stored, received } = await compareCheckpoints(noteOf(views, base.stored), noteOf(views, base.received), policyOf(views, base.policy),
      { at: item.at, ...limitsOf(item), readTile: readFrom(views, larger.checkpoint, []) });
    return { expected: result, stored: stored.policy, received: received.policy };
  },
  postAddCheckpoint: (base, item) => withServer(() => views.lines[base.reply].text, async (prefix, requests) => {
    let expected;
    try {
      const { status } = await postAddCheckpoint(prefix, `old 0\n\n${noteOf(views, base.note)}`, witnessOf(views.keys.w1, item));
      expected = `HTTP_${status}`;
    } catch (error) { expected = codeOf(error); }
    return { expected, requests: requests.length };
  }),
  collectWitnessLines: (base, item) => withServer(() => views.lines[base.reply].text, async (prefix, requests) => {
    // `logLinesSent` is the number of log lines in the one request.
    const common = () => ({ requests: requests.length, ...(requests.length && { logLinesSent: requests[0].split('\n').filter(line => line.startsWith(`\u2014 ${views.keys.log.name} `)).length }) });
    try {
      const { note, quorumMet, witnesses } = await collectWitnessLines(noteOf(views, base.note), policyOf(views, base.policy, () => prefix),
        { clock: () => item.at, ...limitsOf(item), ...(base.keepLines && { keepLines: true }), readTile: readFrom(views, base.note.checkpoint, []), signal: signal() });
      return { expected: quorumMet ? 'QUORUM_MET' : 'QUORUM_NOT_MET', ...common(), witness: witnesses[0].result, final: namesOf(views, note) };
    } catch (error) { return { expected: codeOf(error), ...common() }; }
  }),
  async publishCheckpoint(base, item) {
    let text = base.stored && publishedNote(published, base.stored), reads = 0, writes = 0;
    const store = { read: async () => { reads++; return text; }, replace: async (previous, next) => { if (previous !== text) return false; writes++; text = next; return true; } };
    const common = () => ({ reads, writes, final: text && namesOf(published, text) });
    try {
      const result = await publishForCase(item.id, publishedNote(published, base.note), policyOf(published, base.policy), { clock: () => item.at, ...limitsOf(item) }, store);
      return { expected: result.published ? 'PUBLISHED' : 'KEPT', quorumMet: result.quorumMet, ...common() };
    } catch (error) { return { expected: codeOf(error), ...common() }; }
  },
  compareWitnessViews: (base, item) => withServer(() => noteOf(views, base.view), async prefix => {
    const readTile = async (path, { size, root }) => {
      const [id] = Object.entries(views.checkpoints).find(([, checkpoint]) => checkpoint.size === size.toString() && checkpoint.rootHex === root.toString('hex'));
      return treeOf(views, id).read(path);
    };
    const { result, witnesses, newest } = await compareWitnessViews(noteOf(views, base.stored), policyOf(views, base.policy),
      { prefixes: new Map([[base.ask, prefix]]), clock: () => item.at, ...limitsOf(item), readTile, signal: signal() });
    return { expected: result, witness: witnesses.find(({ name }) => name.toString() === base.ask).result,
      newest: newest && { source: newest.source === null ? 'stored' : newest.source.toString(), policy: newest.policy } };
  }),
};
export const runCase = async ({ bases }, item) => runners[bases[item.base].function](bases[item.base], item);
