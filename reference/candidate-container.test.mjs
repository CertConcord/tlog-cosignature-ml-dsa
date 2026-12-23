import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {selectMlDsa87Key} from './extension.mjs';
import {assertSelectedKey} from './selected-key-assert.mjs';

const vector=JSON.parse(readFileSync(new URL('../vectors/candidate-container.json',import.meta.url)));
const source=JSON.parse(readFileSync(new URL('../vectors/key-discovery.json',import.meta.url)));
const name=Buffer.from(vector.nameUtf8Hex,'hex').toString('utf8');
const keyBytes=Object.fromEntries(Object.entries(source.keys).map(([id,hex])=>[id,Buffer.from(hex,'hex')]));
const keys=Object.fromEntries(Object.entries(keyBytes).map(([id,bytes])=>[id,createPublicKey({key:bytes,format:'der',type:'spki'})]));

test('candidate container fixes name, hint, ML-DSA-87 and ML-DSA-44 bytes',()=>{
  assert.equal(vector.profile,source.profile);
  assert.equal(name,source.name);
  assert.equal(vector.keyHintHex,source.keyHint);
  for(const [id,bytes] of Object.entries(keyBytes))
    assert.equal(createHash('sha256').update(bytes).digest('hex'),vector.spkiSha256[id]);
});

for(const item of vector.cases)test('candidate container: '+item.id,()=>{
  const ordinary=item.keys.map(id=>({name,publicKey:keys[id]}));
  let candidates=ordinary;
  if(item.kind==='active-proxy')candidates=new Proxy(ordinary,{});
  if(item.kind==='revoked-proxy'){
    const wrapper=Proxy.revocable(ordinary,{});
    wrapper.revoke();
    candidates=wrapper.proxy;
  }
  const select=()=>selectMlDsa87Key(name,Buffer.from(vector.keyHintHex,'hex'),candidates);
  if(item.expected==='VALID')assertSelectedKey(select(),keys.primary,keyBytes.primary);
  else assert.throws(select,{code:item.expected});
});
