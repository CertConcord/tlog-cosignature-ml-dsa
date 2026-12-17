import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { postSignSubtree } from './client.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeRequestForHttp } from './transport.mjs';

const read = path => readFileSync(new URL('../' + path, import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const vector = JSON.parse(read('vectors/subtree-extension-lines.json'));
const sourceBytes = read(vector.source.vector);
const source = JSON.parse(sourceBytes);
const witness = { name: vector.witness.name, at: vector.witness.at,
  publicKey: createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' }) };
const signature = Buffer.from(source.subtree.signatureHex, 'hex');
const storedResponse = Buffer.from(source.subtree.response.utf8Hex, 'hex');
const requests = Object.fromEntries(Object.entries(vector.requests).map(([id, item]) => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return [id, bytes.toString('utf8')];
}));

test('the extension requests are the frozen checkpoint-extension subtree requests', () => {
  assert.equal(sha(sourceBytes), vector.source.sha256);
  assert.deepEqual(source.subtree.cases.map(item => item.request.sha256).sort(),
    [vector.requests['extension-v1'].sha256, vector.requests['extension-v2'].sha256].sort());
  for (const id of ['extension-v1', 'extension-v2'])
    assert.equal(requests[id].replace(/\nopaque: v[12]\n\n/, '\n\n'), requests['without-extension']);
  assert.equal(sha(storedResponse), vector.response.sha256);
});

assert.equal(vector.cases.length, 18);
for (const item of vector.cases) {
  test(`subtree extension lines: ${item.id}`, async () => {
    const text = requests[item.request];
    let signerCalls = 0, httpRequests = 0;
    const settings = { ...witness, originKnown: value => value === vector.origin,
      sign: () => { signerCalls++; return Buffer.from(signature); } };
    const code = fn => { try { fn(); return 'VALID'; } catch (error) { return error.code; } };
    let actual;
    if (item.entry === 'verifySubtreeCheckpoint') actual = code(() => verifySubtreeCheckpoint(text.slice(text.indexOf('\n\n') + 2), witness));
    else if (item.entry === 'verifySubtreeRequest') actual = code(() => verifySubtreeRequest(text, witness));
    else if (item.entry === 'verifySubtreeRequestForHttp') actual = code(() => verifySubtreeRequestForHttp(text, witness));
    else if (item.entry.startsWith('processSignSubtree')) {
      const result = item.entry === 'processSignSubtree' ? processSignSubtree(text, settings)
        : processSignSubtreeBytes(Buffer.from(text, 'utf8'), settings);
      actual = `HTTP_${result.status}`;
      if (result.status === 200) assert.deepEqual(Buffer.from(result.body), storedResponse);
      else assert.equal(result.body, '');
    } else {
      assert.equal(item.entry, 'postSignSubtree');
      const server = createServer((request, response) => { httpRequests++; response.writeHead(200); response.end(storedResponse); });
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      try {
        await postSignSubtree(`http://127.0.0.1:${server.address().port}/`, text, witness);
        actual = 'VALID';
      } catch (error) { actual = error.code; }
      finally { await new Promise(resolve => server.close(resolve)); }
    }
    assert.equal(actual, item.expected);
    assert.equal(signerCalls, item.signerCalls);
    assert.equal(httpRequests, item.httpRequests);
  });
}
