import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mlDsa87KeyID, selectMlDsa87Key, subtreeInput, verifyCosignature } from './extension.mjs';
import { assertSelectedKey } from './selected-key-assert.mjs';

const raw = readFileSync(new URL('../vectors/selected-key-snapshot.json', import.meta.url));
const vector = JSON.parse(raw);
const sources = Object.fromEntries(vector.sources.map(item => {
  const bytes = readFileSync(new URL('../' + item.path, import.meta.url));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256);
  return [item.path, JSON.parse(bytes)];
}));
const discovery = sources['vectors/key-discovery.json'];
const prefix = sources['vectors/prefix.json'];
const name = Buffer.from(vector.nameUtf8Hex, 'hex').toString('utf8');
const selectedSpki = Buffer.from(vector.selectedSpkiHex, 'hex');
const context = { ...prefix.context, root: Buffer.from(prefix.context.root, 'hex') };
const input = Buffer.from(vector.signedInputHex, 'hex');
const signature = Buffer.from(vector.signatureHex, 'hex');
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const hint = hex => Buffer.from(hex, 'hex');

test('selected key vector fixes admitted SPKI, hint, input and signature bytes', () => {
  assert.equal(vector.profile, discovery.profile);
  assert.equal(name, discovery.name);
  assert.equal(vector.hintHex, discovery.keyHint);
  assert.equal(vector.selectedSpkiHex, discovery.keys.primary);
  assert.equal(vector.signedInputHex, prefix.input);
  assert.equal(vector.signatureHex, prefix.signature);
  assert.deepEqual(subtreeInput(context), input);
  assert.equal(createHash('sha256').update(selectedSpki).digest('hex'), vector.selectedSpkiSha256);
  assert.equal(createHash('sha256').update(signature).digest('hex'), vector.signatureSha256);
  assert.equal(mlDsa87KeyID(name, publicKey(discovery.keys.primary)).toString('hex'), vector.hintHex);
  assert.equal(mlDsa87KeyID(name, publicKey(discovery.keys.second)).toString('hex'), vector.secondHintHex);
  assert.notEqual(vector.hintHex, vector.secondHintHex);
});

for (const item of vector.cases) test('selected key snapshot: ' + item.id, () => {
  const original = publicKey(discovery.keys.primary);
  const second = publicKey(discovery.keys.second);
  const legacy44 = publicKey(discovery.keys.legacy44);
  const originalPrototype = Object.getPrototypeOf(original);
  let getterReads = 0;
  const primary = { name, publicKey: original };
  let registry = [primary];
  let selectedHint = hint(vector.hintHex);
  switch (item.scenario) {
    case 'single-primary':
    case 'caller-mutates-primary-prototype-after-return': break;
    case 'later-unrelated-name-mutates-primary-prototype':
      registry.push({ get name() {
        getterReads++;
        Object.setPrototypeOf(original, {});
        return 'unrelated.example';
      }, publicKey: second });
      break;
    case 'same-primary-object-twice': registry.push({ name, publicKey: original }); break;
    case 'separate-primary-objects-with-identical-spki':
      registry.push({ name, publicKey: publicKey(discovery.keys.primary) }); break;
    case 'ml-dsa-44-only': registry = [{ name, publicKey: legacy44 }]; break;
    case 'primary-with-second-hint': selectedHint = hint(vector.secondHintHex); break;
    case 'primary-plus-64-unrelated':
      registry.push(...Array.from({ length: 64 }, () => ({ name: 'unrelated.example', publicKey: second })));
      break;
    default: throw new Error(item.scenario);
  }
  const select = () => selectMlDsa87Key(name, selectedHint, registry);
  try {
    if (item.expected !== 'VALID') assert.throws(select, { code: item.expected });
    else {
      const selected = select();
      if (item.scenario === 'caller-mutates-primary-prototype-after-return') Object.setPrototypeOf(original, {});
      assertSelectedKey(selected, original, selectedSpki);
      assert.equal(mlDsa87KeyID(name, selected).toString('hex'), vector.hintHex);
      assert.equal(verifyCosignature(context, signature, selected), true);
      assert.notStrictEqual(selected, original);
    }
    assert.equal(getterReads, item.scenario === 'later-unrelated-name-mutates-primary-prototype' ? 1 : 0);
  } finally {
    Object.setPrototypeOf(original, originalPrototype);
  }
});
