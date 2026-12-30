// Runs the cases of the five witness-collect vector files over loopback HTTP. Used by the
// vector builders and the Node tests only.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { checkpointBody, verifierKey } from './key-rotation-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { collectWitnessLines } from './witness-collect.mjs';

export const sha = value => createHash('sha256').update(value).digest('hex');
export const sourcePaths = ['vectors/key-rotation.json', 'vectors/tlog-policy.json'];
const [rotation, policies] = sourcePaths.map(path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url))));
export const checkpoints = { one: rotation.checkpoints.one, next: rotation.checkpoints.next };

const verifierKeyOf = (vector, id) => vector.keys[id] ? verifierKey(vector.keys[id])
  : rotation.keys[id] ? verifierKey(rotation.keys[id]) : policies.vkeys[id];
export const lineOf = (vector, id) => vector.lines[id]?.text ?? rotation.lines[id]?.text ?? policies.lines[id];

// `fill` adds lines of unlisted keys: `count` lines whose last one has `bytes` payload
// bytes and `pad` more characters in its name.
export function buildNote(vector, { checkpoint, lines, fill = { count: 0 } }) {
  const filler = Array.from({ length: fill.count }, (_, index) =>
    `\u2014 filler.example/${index}${index === fill.count - 1 ? 'x'.repeat(fill.pad ?? 0) : ''} ${Buffer.alloc(index === fill.count - 1 && fill.bytes ? fill.bytes : 5, index + 1).toString('base64')}\n`);
  return `${checkpointBody((vector.checkpoints ?? checkpoints)[checkpoint])}\n${lines.map(id => lineOf(vector, id)).join('')}${filler.join('')}`;
}

// The only tile of the tree with two records.
const tile = Buffer.concat(['a', 'b'].map(id => createHash('sha256').update(`\0${rotation.records[id]}`).digest()));
// The only tile of a corpus with its own tree of up to 255 records.
export const recordTile = ({ recordPrefixAscii, recordCount }) => Buffer.concat(Array.from({ length: recordCount }, (_, i) =>
  createHash('sha256').update(`\0${recordPrefixAscii}${i}`).digest()));
const never = () => new Promise(() => {});

// fetch refuses these ports, and a system can assign one of them to a test server.
const refusedPorts = new Set([1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080]);
export async function listen(server) {
  for (;;) {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    if (!refusedPorts.has(server.address().port)) return;
    await new Promise(resolve => server.close(resolve));
  }
}

// `attempts`, `keepLines` and `maxFutureSkew` of a case are the settings of those names. A silent reply with `abort` fires the signal.
// `clock` lists what each read of the clock gives, where 'throws' is an error, and a reply with `afterClockReads` waits for that many reads.
export async function runCase(vector, item) {
  const caseTile = vector.recordCount ? recordTile(vector) : tile;
  const abort = new AbortController();
  const requests = {}, answered = {}, tileReads = [], servers = {}, waiting = [];
  let reads = 0;
  const finished = id => (answered[id] ??= Promise.withResolvers());
  for (const id of Object.keys(item.replies)) {
    requests[id] = [];
    const server = createServer(async (request, response) => {
      const parts = [];
      for await (const part of request) parts.push(part);
      // A request that the script does not expect is recorded and gets 500.
      const reply = item.replies[id][requests[id].length] ?? { status: 500 };
      requests[id].push(sha(Buffer.concat(parts)));
      if (reply.after) await finished(reply.after).promise;
      if (reads < reply.afterClockReads) await new Promise(resolve => waiting.push([reply.afterClockReads, resolve]));
      if (reply.silent) { finished(id).resolve(); if (reply.abort) abort.abort(); return; }
      if (reply.close) { request.socket.destroy(); return; }
      const headers = reply.status === 409 ? { 'content-type': reply.type ?? 'text/x.tlog.size' } : reply.location ? { location: address(reply.location) } : {};
      const body = reply.lines ? reply.lines.map(line => lineOf(vector, line)).join('') : 'x'.repeat(reply.length ?? 0) + (reply.body ?? '');
      response.on('finish', () => finished(id).resolve());
      response.writeHead(reply.status, headers).end(body);
    });
    await listen(server);
    servers[id] = server;
  }
  const address = id => `http://127.0.0.1:${servers[id].address().port}`;
  // `<url:a>` is the address of server a and `<octet:ff>` one octet.
  const text = item.policy.map(line => line.replace(/<url:([a-z0-9]+)>/g, (_, id) => address(id))
    .replace(/<octet:([0-9a-f]{2})>/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/<([a-z0-9-]+)>/g, (_, id) => verifierKeyOf(vector, id)) + '\n').join('');
  if (item.abort === 'start') abort.abort();
  // The clock is read once at the start, once for each response with status 200 and once at the end.
  const clock = () => {
    reads++;
    if (reads === item.abortAfterResponses + 1) setImmediate(() => abort.abort());
    for (const [count, resolve] of waiting) if (reads >= count) resolve();
    if (item.clock) {
      if (item.clock[reads - 1] === 'throws') throw Object.assign(new Error('clock'), { code: 'CASE_CLOCK' });
      return item.clock[reads - 1];
    }
    return reads === 1 ? vector.at : item.later ?? vector.at;
  };
  const readTile = path => {
    tileReads.push(path);
    if (item.tile === 'fails') throw new Error('tile store');
    if (item.tile === 'open') { setImmediate(() => abort.abort()); return never(); }
    return item.tile === 'other' ? Buffer.alloc(caseTile.length) : caseTile;
  };
  const common = () => ({ requests, tileReads, ...(item.clock ? { clockReads: reads } : {}) });
  try {
    const counting = countingForCase(item.id);
    const result = await collectWitnessLines(buildNote(vector, item), parseTlogPolicy(Buffer.from(text, 'latin1'), counting), { clock, readTile, attempts: item.attempts, keepLines: item.keepLines, maxFutureSkew: item.maxFutureSkew, signal: abort.signal });
    removeCountMarker(result, counting);
    removeCountMarker(result.verified, counting);
    return { expected: result.quorumMet ? 'QUORUM_MET' : 'QUORUM_NOT_MET', ...common(), noteSha256: sha(result.note),
      counted: result.verified?.witnesses.map(({ name }) => name.toString()) ?? null,
      witnesses: result.witnesses.map(({ name, result: code, status, latestSize }) => ({ name: name.toString(), result: code,
        ...(status === undefined ? {} : { status }), ...(latestSize === undefined ? {} : { latestSize: latestSize.toString() }) })) };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code, ...common() };
  } finally {
    await Promise.all(Object.values(servers).map(server => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); }));
  }
}
