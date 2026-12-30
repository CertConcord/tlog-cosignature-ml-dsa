// Runs the cases of vectors/witness-views.json with loopback witnesses. Used by the
// vector builder and the Node test only.
import { createServer } from 'node:http';
import { noteOf, policyOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { compareWitnessViews } from './witness-views.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';

// `fill` adds that many signature lines of unknown keys, `fillOctets` one line with that many octets.
export const viewNote = (vector, { fill = 0, fillOctets = 0, ...side }) => noteOf(vector, side) +
  Array.from({ length: fill }, (_, index) => `\u2014 filler.example/${index} ${Buffer.alloc(5, index + 1).toString('base64')}\n`).join('') +
  (fillOctets ? `\u2014 filler.example/large ${Buffer.alloc(fillOctets, 1).toString('base64')}\n` : '');
const label = source => source === null ? 'stored' : source.toString();
const flip = bytes => { const copy = Buffer.from(bytes); copy[0] ^= 1; return copy; };

// `item.clock` lists the values of the clock, the last one also for later reads: `at` is the
// time of the vector, and the others are faults. A reply with `afterReads` waits for that many.
const clockValues = { at: vector => vector.at, throws: () => { throw new Error('clock'); }, promise: async () => 0, negative: () => -1 };
// `change.clock` gives the time of each read, counted from 1.
export async function runViews(vector, item, change = {}) {
  let responses = 0;
  const abort = new AbortController(), requests = {}, servers = {}, tileReads = [];
  const address = id => `http://127.0.0.1:${servers[id].address().port}`;
  for (const [id, reply] of Object.entries(item.servers)) {
    requests[id] = [];
    servers[id] = createServer(async (request, response) => {
      request.resume();
      requests[id].push(`${request.method} ${request.url}`);
      if (reply.silent) return;
      while (responses < (reply.afterReads ?? 0) && !request.socket.destroyed) await new Promise(resolve => setTimeout(resolve, 5));
      if (reply.close) { request.socket.destroy(); return; }
      const body = reply.checkpoint ? viewNote(vector, reply) : reply.bodyHex ? Buffer.from(reply.bodyHex, 'hex') : 'x'.repeat(reply.length ?? 0);
      if (reply.cut) {
        response.writeHead(200, { 'content-length': Buffer.byteLength(body) + 1 });
        response.write(body, () => request.socket.destroy());
        return;
      }
      response.writeHead(reply.status ?? 200, reply.location ? { location: `${address(reply.location)}/` } : {}).end(body);
    });
    await listen(servers[id]);
  }
  if (item.abort === 'start') abort.abort();
  // The clock is read once for each 404 and each 200 with a body that can be read.
  const clock = () => {
    if (++responses === item.abortAfterResponses) setImmediate(() => abort.abort());
    return change.clock ? change.clock(responses) : clockValues[item.clock?.[responses - 1] ?? item.clock?.at(-1) ?? 'at'](vector);
  };
  const readTile = async (path, { source, size, root }) => {
    tileReads.push(`${label(source)} ${path}`);
    const fault = item.tiles?.[label(source)];
    if (fault === 'fails') throw new Error('tile store');
    if (fault === 'absent') return undefined;
    const [id] = Object.entries(vector.checkpoints).find(([, item]) => item.size === size.toString() && item.rootHex === root.toString('hex'));
    const bytes = treeOf(vector, id).read(path);
    return fault === 'flip' ? flip(bytes) : bytes;
  };
  const prefixes = new Map(Object.entries(item.prefixes).map(([name, id]) => [name, address(id) + (item.path ?? '')]));
  try {
    const counting = countingForCase(item.id);
    const result = await compareWitnessViews(viewNote(vector, item.stored), policyOf(vector, item.policy, counting),
      { prefixes, clock, readTile, signal: abort.signal, ...(item.maxAge !== undefined && { maxAge: item.maxAge }) });
    removeCountMarker(result.newest, counting);
    return { value: result, clockReads: responses, outcome: { expected: result.result, requests, tileReads,
      witnesses: result.witnesses.map(({ name, result: code, status, size, root }) => ({ name: name.toString(), result: code,
        ...(status !== undefined && { status }), ...(size !== undefined && { size: size.toString(), rootHex: root.toString('hex') }) })),
      evidence: result.evidence.map(({ sources, evidence: { storedNote, receivedNote, computedRoot, proof } }) => ({ sources: sources.map(label),
        noteSha256: [sha(storedNote), sha(receivedNote)], computedRootHex: computedRoot?.toString('hex') ?? null, proof: proof.map(hash => hash.toString('hex')) })),
      unverified: result.unverified.map(({ source, size, ...rest }) => ({ source: label(source), size: size.toString(), ...rest })),
      newest: result.newest && { source: label(result.newest.source), size: result.newest.size.toString(), noteSha256: sha(result.newest.note), policy: result.newest.policy } } };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { clockReads: responses, outcome: { expected: error.code, ...(error.note && { note: error.note }), requests, tileReads } };
  } finally {
    await Promise.all(Object.values(servers).map(server => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); }));
  }
}
