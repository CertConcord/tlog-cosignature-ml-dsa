// Freeze subtree-gate outcomes for checkpoints carrying one extension line after the
// root under a valid witness cosignature, and for the same request without it.
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { postSignSubtree } from '../reference/client.mjs';
import { processSignSubtree, processSignSubtreeBytes } from '../reference/http.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeRequestForHttp } from '../reference/transport.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourcePath = 'vectors/checkpoint-extensions.json';
const sourceBytes = readFileSync(new URL('../' + sourcePath, import.meta.url));
const source = JSON.parse(sourceBytes);
const witnessKey = createPublicKey({ key: Buffer.from(source.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const witness = { name: source.witness.name, publicKey: witnessKey, at: source.witness.at };
const origin = source.log.origin;
const signature = Buffer.from(source.subtree.signatureHex, 'hex');
const storedResponse = Buffer.from(source.subtree.response.utf8Hex, 'hex');

const requests = {};
for (const item of source.subtree.cases) {
  const text = Buffer.from(item.request.utf8Hex, 'hex').toString('utf8');
  const match = /\nopaque: (v[12])\n\n/.exec(text);
  assert(match);
  requests['extension-' + match[1]] = text;
}
const stripped = requests['extension-v1'].replace('\nopaque: v1\n\n', '\n\n');
assert.equal(stripped, requests['extension-v2'].replace('\nopaque: v2\n\n', '\n\n'));
requests['without-extension'] = stripped;
const checkpointOf = text => text.slice(text.indexOf('\n\n') + 2);

async function outcome(entry, text) {
  let signerCalls = 0, httpRequests = 0;
  const settings = { ...witness, originKnown: value => value === origin,
    sign: () => { signerCalls++; return Buffer.from(signature); } };
  const code = fn => { try { fn(); return 'VALID'; } catch (error) { return error.code ?? String(error); } };
  let expected;
  if (entry === 'verifySubtreeCheckpoint') expected = code(() => verifySubtreeCheckpoint(checkpointOf(text), witness));
  else if (entry === 'verifySubtreeRequest') expected = code(() => verifySubtreeRequest(text, witness));
  else if (entry === 'verifySubtreeRequestForHttp') expected = code(() => verifySubtreeRequestForHttp(text, witness));
  else if (entry === 'processSignSubtree' || entry === 'processSignSubtreeBytes') {
    const result = entry === 'processSignSubtree' ? processSignSubtree(text, settings)
      : processSignSubtreeBytes(Buffer.from(text, 'utf8'), settings);
    expected = `HTTP_${result.status}`;
    if (result.status === 200) assert.deepEqual(Buffer.from(result.body), storedResponse);
    else assert.equal(result.body, '');
  } else {
    const server = createServer((request, response) => { httpRequests++; response.writeHead(200); response.end(storedResponse); });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      await postSignSubtree(`http://127.0.0.1:${server.address().port}/`, text, witness);
      expected = 'VALID';
    } catch (error) { expected = error.code ?? String(error); }
    finally { await new Promise(resolve => server.close(resolve)); }
  }
  return { expected, signerCalls, httpRequests };
}

const entries = ['verifySubtreeCheckpoint', 'verifySubtreeRequest', 'verifySubtreeRequestForHttp',
  'processSignSubtree', 'processSignSubtreeBytes', 'postSignSubtree'];
const accepted = { processSignSubtree: 'HTTP_200', processSignSubtreeBytes: 'HTTP_200' };
const refused = { processSignSubtree: 'HTTP_400', processSignSubtreeBytes: 'HTTP_400' };
const cases = [];
for (const [request, text] of Object.entries(requests)) {
  for (const entry of entries) {
    const result = await outcome(entry, text);
    const control = request === 'without-extension';
    assert.equal(result.expected, control ? (accepted[entry] ?? 'VALID') : (refused[entry] ?? 'SUBTREE_CHECKPOINT_EXTENSIONS'), `${request} ${entry}`);
    assert.equal(result.signerCalls, control && entry.startsWith('process') ? 1 : 0, `${request} ${entry}`);
    assert.equal(result.httpRequests, control && entry === 'postSignSubtree' ? 1 : 0, `${request} ${entry}`);
    cases.push({ id: `subtree-${request}-${entry}`, request, entry, ...result });
  }
}

const vector = {
  schemaVersion: 1,
  source: { vector: sourcePath, sha256: sha(sourceBytes) },
  witness: { name: witness.name, spkiHex: source.witness.spkiHex, at: witness.at },
  origin,
  requests: Object.fromEntries(Object.entries(requests).map(([id, text]) => [id,
    { utf8Hex: Buffer.from(text, 'utf8').toString('hex'), bytes: Buffer.byteLength(text), sha256: sha(Buffer.from(text, 'utf8')) }])),
  response: { bytes: storedResponse.length, sha256: sha(storedResponse) },
  cases,
};
writeFileSync(new URL('../vectors/subtree-extension-lines.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('subtree extension-line vectors', cases.length, cases.map(item => `${item.id}:${item.expected}`).join(' '));
