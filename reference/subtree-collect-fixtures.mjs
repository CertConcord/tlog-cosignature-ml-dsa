// Runs the cases of vectors/subtree-collect.json with scripted loopback witnesses. Used
// by the vector builder and the Node test only.
import { createServer } from 'node:http';
import { noteOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { collectSubtreeSignatures, verifySubtreeSignatures } from './subtree-collect.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { listen } from './witness-collect-fixtures.mjs';

const never = () => new Promise(() => {});
// `<w1>` is the verifier key of w1 and `<url:a>` the address of server a.
export const policyOf = (vector, lines, address = id => `http://127.0.0.1:1/${id}`, counting) => parseTlogPolicy(Buffer.from(lines.map(line =>
  line.replace(/<url:([a-z]+)>/g, (_, id) => address(id)).replace(/<([a-z0-9-]+)>/g, (_, id) => verifierKey(vector.keys[id])) + '\n').join('')), counting);
const signatureOf = (vector, id) => Buffer.from(vector.signatures[id].base64, 'base64');
const quorum = ({ quorumMet, quorumNone }) => ({ quorumMet, quorumNone });
const fault = error => { if (typeof error.code !== 'string') throw error; return { expected: error.code, ...(error.path && { path: error.path }), ...(error.keyIDHex && { keyIDHex: error.keyIDHex }) }; };

// `change.clock` gives the time of each read, counted from 0.
export async function runCollect(vector, item, change = {}) {
  const abort = new AbortController(), requests = {}, servers = {}, tileReads = [];
  const address = id => `http://127.0.0.1:${servers[id].address().port}`;
  for (const [id, replies] of Object.entries(item.servers)) {
    requests[id] = {};
    servers[id] = createServer(async (request, response) => {
      const parts = [];
      for await (const part of request) parts.push(part);
      const body = Buffer.concat(parts), text = body.toString();
      // The key that is asked has the only line of the request.
      const key = Object.keys(replies).find(name => vector.lines[item.asks?.[name] ?? `${item.note.checkpoint}-${name}`]?.text === text.slice(text.lastIndexOf('\u2014'))) ?? 'unexpected';
      (requests[id][key] ??= []).push(`${request.method} ${request.url} ${sha(body)}`);
      const reply = replies[key] ?? { status: 500 };
      if (reply.silent) return;
      if (reply.close) { request.socket.destroy(); return; }
      const answer = reply.signature ? signatureOf(vector, reply.signature).toString('base64') + '\n' : reply.line ? vector.lines[reply.line].text
        : reply.lineOctets ? Buffer.from(vector.lines[reply.lineOctets.line].text.split(' ')[2], 'base64').subarray(reply.lineOctets.from).toString('base64') + '\n'
        : reply.text ?? 'A'.repeat(reply.length ?? 0);
      if (reply.thenAbort) response.on('finish', () => setTimeout(() => abort.abort(), 250));
      response.writeHead(reply.status ?? 200, reply.location ? { location: `${address(reply.location)}/sign-subtree` } : {}).end(answer);
    });
    await listen(servers[id]);
  }
  if (item.abort === 'start') abort.abort();
  let reads = 0;
  const clock = () => change.clock ? change.clock(reads++) : reads++ === 0 ? vector.at : item.later ?? vector.at;
  const readTile = async path => {
    tileReads.push(path);
    if (item.tile === 'fails') throw new Error('tile store');
    if (item.tile === 'absent') return undefined;
    if (item.tile === 'open') { setImmediate(() => abort.abort()); return never(); }
    const bytes = Buffer.from(treeOf(vector, item.note.checkpoint).read(path));
    if (item.tile === 'flip') bytes[0] ^= 1;
    return bytes;
  };
  try {
    const result = await collectSubtreeSignatures(noteOf(vector, item.note), policyOf(vector, item.policy, address, countingForCase(item.id)),
      { start: BigInt(item.start), end: BigInt(item.end), clock, readTile, signal: abort.signal });
    removeCountMarker(result, countingForCase(item.id));
    return { value: result, outcome: { expected: 'COLLECTED', requests, tileReads, rootHex: result.subtree.root.toString('hex'), ...quorum(result),
      signatures: result.signatures.map(({ name, signature }) => ({ name: name.toString(), sha256: sha(signature) })),
      witnesses: result.witnesses.map(({ name, result: code, status }) => ({ name: name.toString(), result: code, ...(status !== undefined && { status }) })) } };
  } catch (error) { return { outcome: { ...fault(error), requests, tileReads } }; } finally {
    await Promise.all(Object.values(servers).map(server => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); }));
  }
}

// An offline case names a subtree and pairs of a key and a signature.
export const offlineInputs = (vector, { subtree: { origin, start, end, rootHex }, signatures }) => [{ origin, start: BigInt(start), end: BigInt(end), root: Buffer.from(rootHex, 'hex') },
  signatures.map(({ key, signature }) => {
    const { name } = vector.keys[key], [, keyIDHex] = verifierKey(vector.keys[key]).split('+');
    return { keyName: name, keyIDHex, signature: signatureOf(vector, signature) };
  })];
export function checkOffline(vector, item) {
  try {
    const counting = countingForCase(item.id);
    const result = verifySubtreeSignatures(...offlineInputs(vector, item), policyOf(vector, item.policy, undefined, counting));
    removeCountMarker(result, counting);
    return { expected: 'VERIFIED', ...quorum(result), counted: result.signatures.map(({ name }) => name.toString()), notListed: result.notListed };
  } catch (error) { return fault(error); }
}
