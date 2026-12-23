import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpointBytes } from './add-checkpoint.mjs';
import { verifyCosignature } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-root-extent.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/add-state-root.json', import.meta.url));
const sha = value => createHash('sha256').update(value).digest('hex');
assert.equal(sha(sourceBytes), vector.source.sha256);
const raw = entry => {
  const value = Buffer.from(entry.utf8Hex, 'hex');
  assert.equal(value.length, entry.bytes);
  assert.equal(sha(value), entry.sha256);
  return value;
};
const request = raw(vector.request);
const success = raw(vector.success);
const conflict = raw(vector.conflict);
const root = Buffer.from(vector.rootHex, 'hex');
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const witness = publicKey(vector.witness.spkiHex);
const log = publicKey(vector.log.spkiHex);
const payload = Buffer.from(success.toString('utf8').trimEnd().split(' ').at(-1), 'base64');
const signature = Buffer.from(payload.subarray(12));
assert.equal(signature.length, 4627);
assert(verifyCosignature({ name: vector.witness.name, origin: vector.log.origin, start: 0n,
  end: 13n, root: Buffer.from(JSON.parse(sourceBytes).roots.new13Hex, 'hex'),
  timestamp: BigInt(vector.witness.at) }, signature, witness));

function replay(item) {
  const ordinary = item.source === 'ordinary';
  const stableOffset = item.source === 'offset-stable';
  const changing = !ordinary && !stableOffset;
  const grows = item.source === 'growing-offset';
  const backing = ordinary ? null : stableOffset ? new ArrayBuffer(33) : grows ? new SharedArrayBuffer(33, { maxByteLength: 34 }) :
    new ArrayBuffer(33, { maxByteLength: 34 });
  const view = ordinary ? Buffer.from(root) : Buffer.from(backing, 1);
  if (!ordinary) view.set(root);
  assert.equal(view.byteLength, 32);
  let reads = 0;
  let signerCalls = 0;
  let armed = false;
  let changes = 0;
  const original = Buffer.alloc;
  if (changing) Buffer.alloc = function(size, ...args) {
    const allocated = Reflect.apply(original, Buffer, [size, ...args]);
    if (armed && size === 32) {
      armed = false;
      if (grows) backing.grow(34);
      else backing.resize(32);
      changes++;
    }
    return allocated;
  };
  const options = { name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => ({ size: BigInt(item.stateSize), timestamp: 1n, get root() { reads++; armed = true; return view; } }),
    sign: () => { signerCalls++; return Buffer.from(signature); } };
  let result;
  try {
    if (item.expected === 'ADD_CHECKPOINT_POLICY')
      assert.throws(() => processAddCheckpointBytes(request, options), { code: item.expected });
    else result = processAddCheckpointBytes(request, options);
  } finally { Buffer.alloc = original; }
  assert.equal(reads, item.rootReads);
  assert.equal(signerCalls, item.signerCalls);
  assert.equal(changes, changing ? 1 : 0);
  if (changing) assert.equal(view.byteLength, grows ? 33 : 31);
  if (item.expected === 'HTTP_200') {
    assert.equal(result.status, 200);
    assert.deepEqual(Buffer.from(result.body), success);
    const separator = request.indexOf(Buffer.from('\n\n'));
    assert(separator > 0);
    assert.deepEqual(Buffer.from(result.record.monitorNote), Buffer.concat([request.subarray(separator + 2), success]));
    assert.deepEqual(result.record.previousRoot, root);
    assert.notEqual(result.record.previousRoot.buffer, view.buffer);
    view[0] ^= 1;
    assert.deepEqual(result.record.previousRoot, root);
  } else if (item.expected === 'HTTP_409') {
    assert.equal(result.status, 409);
    assert.deepEqual(Buffer.from(result.body), conflict);
  }
}

for (const item of vector.cases) test(`fixed state-root extent: ${item.id}`, () => replay(item));
