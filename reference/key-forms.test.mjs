import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, createSecretKey, X509Certificate } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { mlDsa87KeyID } from './extension.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest } from './transport.mjs';

const read = path => readFileSync(new URL('../' + path, import.meta.url));
const vector = JSON.parse(read('vectors/key-forms.json'));
const sources = Object.fromEntries(vector.sources.map(({ path, sha256 }) => {
  const bytes = read(path);
  assert.equal(createHash('sha256').update(bytes).digest('hex'), sha256);
  return [path, JSON.parse(bytes)];
}));
const pkcs8 = Buffer.from(sources['vectors/subtree-live-sign.json'].witness.pkcs8Hex, 'hex');
const sample = label => {
  const item = vector.samples[label], bytes = Buffer.from(item.hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  return bytes;
};
const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });

// `as` says how the bytes of the sample are given.
function valueOf({ as, sample: label }) {
  if (as === 'KeyObject public') return createPublicKey(privateKey);
  if (as === 'KeyObject private') return privateKey;
  if (as === 'KeyObject secret') return createSecretKey(sample(label));
  if (as === 'null') return null;
  if (as === 'undefined') return undefined;
  if (as === 'number') return 1;
  const bytes = sample(label);
  switch (as) {
    case 'Buffer': return bytes;
    case 'Uint8Array': return new Uint8Array(bytes);
    case 'Uint8Array view': return new Uint8Array(Buffer.concat([Buffer.alloc(3, 1), bytes, Buffer.alloc(3, 1)])).subarray(3, 3 + bytes.length);
    case 'ArrayBuffer': return new Uint8Array(bytes).buffer;
    case 'Int8Array': return new Int8Array(bytes);
    case 'Uint8ClampedArray': return new Uint8ClampedArray(bytes);
    case 'DataView': return new DataView(new Uint8Array(bytes).buffer);
    case 'array': return [...bytes];
    case 'proxy': return new Proxy(bytes, {});
    case 'string': return bytes.toString('utf8');
    case 'JSON': return JSON.parse(bytes.toString('utf8'));
    case 'X509Certificate': return new X509Certificate(bytes);
    default: throw new Error(as);
  }
}

function keyOf(item) {
  if (item.value) return { key: valueOf(item.value), reads: {} };
  const fields = Object.fromEntries(Object.entries(item.fields).map(([name, field]) => [name, field.as ? valueOf(field) : field.text]));
  const reads = {};
  if (item.getter) {
    const own = fields[item.getter];
    reads[item.getter] = 0;
    Object.defineProperty(fields, item.getter, { enumerable: true, get() {
      reads[item.getter]++;
      if (item.throws) throw new RangeError('getter');
      return own;
    } });
  }
  if (item.symbol) fields[Symbol(item.symbol)] = 1;
  if (item.hidden) Object.defineProperty(fields, item.hidden, { enumerable: false });
  if (item.inherited) {
    const parent = { [item.inherited]: fields[item.inherited] };
    delete fields[item.inherited];
    Object.setPrototypeOf(fields, parent);
  }
  const key = item.object === 'proxy' ? new Proxy(fields, {}) : item.object === 'inherited' ? Object.create(fields)
    : item.object === 'no prototype' ? Object.setPrototypeOf(fields, null) : fields;
  return { key, reads };
}

for (const item of vector.cases.filter(({ call }) => call === 'mlDsa87KeyID')) test(item.id, () => {
  const { key, reads } = keyOf(item);
  const call = () => mlDsa87KeyID(item.name ?? vector.name, key);
  if (item.expected === 'VALID') assert.equal(call().toString('hex'), vector.hintHex);
  else assert.throws(call, { code: item.expected });
  if (item.reads !== undefined) assert.deepEqual(reads, { [item.getter]: item.reads });
});

for (const item of vector.cases.filter(({ call }) => call === 'postAddCheckpoint')) test(item.id, async () => {
  const { witness, wires } = sources['vectors/http-key-snapshot.json'];
  let posts = 0;
  const server = createServer((request, response) => {
    posts++;
    request.resume().on('end', () => response.end(Buffer.from(wires.add.valid.utf8Hex, 'hex')));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const call = postAddCheckpoint(`http://127.0.0.1:${server.address().port}/witness`, Buffer.from(wires.add.request.utf8Hex, 'hex').toString('utf8'),
      { name: witness.name, at: witness.at, publicKey: keyOf(item).key });
    if (item.expected === 'VALID') assert.equal((await call).status, 200);
    else await assert.rejects(call, { code: item.expected });
    assert.equal(posts, item.posts);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

for (const item of vector.cases.filter(({ call }) => call.startsWith('verifySubtree'))) test(item.id, () => {
  const { witness, wires } = sources['vectors/http-key-snapshot.json'];
  const request = Buffer.from(wires.sign.request.utf8Hex, 'hex').toString('utf8');
  const [verify, text] = item.call === 'verifySubtreeRequest' ? [verifySubtreeRequest, request]
    : [verifySubtreeCheckpoint, request.slice(request.indexOf('\n\n') + 2)];
  const call = publicKey => verify(text, { name: witness.name, at: witness.at, publicKey });
  assert.doesNotThrow(() => call(createPublicKey(privateKey)));
  assert.throws(() => call(createPublicKey(keyOf(item).key)), { code: 'SUBTREE_WITNESS_KEY' });
  assert.throws(() => call(keyOf(item).key), { code: item.expected });
});

test('the encrypted sample holds the published test key', () => {
  assert(createPrivateKey({ key: sample('encryptedPem'), passphrase: vector.passphrase }).equals(privateKey));
});
