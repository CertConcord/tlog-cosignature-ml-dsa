// Runs the cases of vectors/subtree-previous-key.json. Used by the vector builder and the
// Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { noteOf, treeOf } from './checkpoint-follow-fixtures.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { policyOf } from './subtree-collect-fixtures.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { requiredTiles, subtreeProofFromTiles } from './tlog-tiles.mjs';
import { encodeSubtreeRequest } from './transport.mjs';
import { listen } from './witness-collect-fixtures.mjs';

export const sha = value => createHash('sha256').update(value).digest('hex');
export const sourcePaths = ['vectors/subtree-collect.json', 'vectors/key-hint-collision.json', 'vectors/extension-log-line.json'];
const [source, collision, logs] = sourcePaths.map(path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url))));
export const publicKey = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
export const payloadOf = text => Buffer.from(text.trimEnd().split(' ')[2], 'base64');

// The keys, lines and signatures of the source vectors with those of this corpus.
export function materials({ keys, lines, signatures }) {
  const { at, maxFutureSkew, checkpoints, recordPrefixAscii } = source;
  const other = (name, spkiHex) => ({ role: 'witness', name, spkiHex });
  return { at, maxFutureSkew, checkpoints, recordPrefixAscii, lines: { ...source.lines, ...lines }, signatures: { ...source.signatures, ...signatures },
    keys: { ...source.keys, 'hint-first': other('witness.example', collision.firstSpkiHex), 'hint-second': other('witness.example', collision.secondSpkiHex),
      ed25519: other('witness.example/w1', logs.keys.ed25519), ...keys } };
}

export function requestOf(all, { checkpoint, line, start, end, change }) {
  const { origin, size, rootHex } = all.checkpoints[checkpoint], tree = treeOf(all, checkpoint);
  const paths = requiredTiles(BigInt(size), BigInt(start), BigInt(end)).map(({ path }) => path);
  const subtree = subtreeProofFromTiles({ size: BigInt(size), root: Buffer.from(rootHex, 'hex') }, BigInt(start), BigInt(end), new Map(paths.map(path => [path, tree.read(path)])));
  if (change === 'proof') subtree.proof[0][0] ^= 1;
  const text = encodeSubtreeRequest({ ...subtree, checkpoint: noteOf(all, { checkpoint, lines: [line] }) });
  if (change === 'second-line') return text + all.lines['n13-w2'].text;
  return change === 'keyword' ? text.replace('subtree', 'tree') : text;
}

const signatureOf = (all, id) => Buffer.from(all.signatures[id].base64, 'base64');
export function settingsOf(all, item, record) {
  const signer = (index, id) => input => {
    record.calls[index]++;
    record.signedInputSha256 = sha(input);
    if (id === 'throws') throw Object.assign(new Error('signer'), { code: 'SIGNER_STOPPED' });
    return signatureOf(all, id);
  };
  const { name, spkiHex } = all.keys[item.key];
  const settings = { name, publicKey: publicKey(spkiHex), at: item.at ?? all.at, maxFutureSkew: item.maxFutureSkew ?? all.maxFutureSkew,
    originKnown: () => !item.unknownOrigin, sign: signer(0, item.sign) };
  if (item.previous === undefined) return settings;
  if (item.previous === null) return { ...settings, previousKey: null };
  const previousKey = { publicKey: publicKey(all.keys[item.previous].spkiHex), sign: signer(1, item.previousSign) };
  if (item.form === 'no-signer') delete previousKey.sign;
  if (item.form === 'proxy-of-the-key') previousKey.publicKey = new Proxy(previousKey.publicKey, {});
  return { ...settings, previousKey: item.form === 'proxy' ? new Proxy(previousKey, {}) : previousKey };
}

// `run` is one of the two entries.
export const entries = { text: processSignSubtree, bytes: (text, settings) => processSignSubtreeBytes(Buffer.from(text), settings) };
export function runCase(all, item, run) {
  const record = { calls: [0, 0] };
  let expected;
  try {
    const { status, body } = run(requestOf(all, item), settingsOf(all, item, record));
    expected = `HTTP_${status}`;
    if (body !== '') record.responseSha256 = sha(body);
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    expected = error.code;
  }
  return { expected, ...record };
}
// The same request to a witness without the setting.
export const withoutSetting = ({ previous, previousSign, form, ...item }) => item;

// A reader collects the subtree signatures from one witness that runs the byte entry.
export async function runCollect(all, item) {
  const statuses = [], record = { calls: [0, 0] }, counting = countingForCase(item.id);
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    const { status, body } = processSignSubtreeBytes(Buffer.concat(parts), settingsOf(all, item, record));
    statuses.push(status);
    response.writeHead(status).end(body);
  });
  await listen(server);
  try {
    const result = await collectSubtreeSignatures(noteOf(all, { checkpoint: item.checkpoint, lines: item.lines }),
      policyOf(all, item.policy, () => `http://127.0.0.1:${server.address().port}`, counting), { start: BigInt(item.start), end: BigInt(item.end),
        clock: () => all.at, readTile: async path => treeOf(all, item.checkpoint).read(path), signal: AbortSignal.timeout(30000) });
    removeCountMarker(result, counting);
    return { result, outcome: { statuses: statuses.sort(), calls: record.calls, quorumMet: result.quorumMet,
      witnesses: result.witnesses.map(({ name, result: code }) => `${name} ${code}`), signatures: result.signatures.map(({ signature }) => sha(signature)) } };
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
