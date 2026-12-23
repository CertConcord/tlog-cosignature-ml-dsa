import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mlDsa87KeyID,selectMlDsa87Key} from './extension.mjs';
import {assertSelectedKey} from './selected-key-assert.mjs';

const vector=JSON.parse(readFileSync(new URL('../vectors/key-hint-collision.json',import.meta.url)));
const sourceBytes=readFileSync(new URL('../'+vector.sourceSignedInputVector,import.meta.url));
const source=JSON.parse(sourceBytes);
const discovery=JSON.parse(readFileSync(new URL('../vectors/key-discovery.json',import.meta.url)));
const name=Buffer.from(vector.nameUtf8Hex,'hex').toString('utf8');
const spki={first:Buffer.from(vector.firstSpkiHex,'hex'),second:Buffer.from(vector.secondSpkiHex,'hex'),
  legacy44:Buffer.from(discovery.keys.legacy44,'hex')};
const keys=Object.fromEntries(Object.entries(spki).map(([id,bytes])=>[id,createPublicKey({key:bytes,format:'der',type:'spki'})]));
const input=Buffer.from(vector.signedInputHex,'hex');
const signature=Buffer.from(vector.secondSignatureHex,'hex');
const verifies=id=>verify(null,input,{key:keys[id],context:Buffer.alloc(0)},signature);

test('distinct ML-DSA-87 SPKIs share the four-byte hint but not signature authority',()=>{
  assert.equal(createHash('sha256').update(sourceBytes).digest('hex'),vector.sourceSha256);
  assert.equal(vector.profile,source.profile);
  assert.equal(name,Buffer.from(source.nameUtf8Hex,'hex').toString('utf8'));
  assert.deepEqual(input,Buffer.from(source.signedInputHex,'hex'));
  assert.equal(spki.first.length,2614);
  assert.equal(spki.second.length,2614);
  assert.equal(input.length,103);
  assert.equal(signature.length,4627);
  assert.notDeepEqual(spki.first,spki.second);
  assert.equal(mlDsa87KeyID(name,keys.first).toString('hex'),vector.keyHintHex);
  assert.equal(mlDsa87KeyID(name,keys.second).toString('hex'),vector.keyHintHex);
  assert.equal(verifies('first'),vector.signatureChecks.first);
  assert.equal(verifies('second'),vector.signatureChecks.second);
});

for(const item of vector.cases)test('ML-DSA-87 hint collision: '+item.id,()=>{
  const candidates=item.keys.map(id=>({name,publicKey:keys[id]}));
  const select=()=>selectMlDsa87Key(name,Buffer.from(vector.keyHintHex,'hex'),candidates);
  if(item.expected==='VALID'){
    const selected=select();
    assertSelectedKey(selected,keys[item.selected],spki[item.selected]);
    assert.equal(verify(null,input,{key:selected,context:Buffer.alloc(0)},signature),item.selected==='second');
  } else assert.throws(select,{code:item.expected});
});
