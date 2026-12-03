import assert from 'node:assert/strict';
import {createPrivateKey,createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {mlDsa87KeyID} from './extension.mjs';

const vector=JSON.parse(readFileSync(new URL('../vectors/direct-config-import.json',import.meta.url)));
const live=JSON.parse(readFileSync(new URL('../vectors/subtree-live-sign.json',import.meta.url)));
const name=Buffer.from(vector.nameUtf8Hex,'hex').toString('utf8');

for(const item of vector.cases)test(`direct key config import: ${item.id}`,()=>{
  const bytes=Buffer.from(vector.samples[item.sample].hex,'hex');
  assert.equal(bytes.length,vector.samples[item.sample].bytes);
  let key;
  if(item.mode==='der')key={key:bytes,format:'der',type:'spki'};
  else if(item.mode==='native-public')key=createPublicKey({key:bytes,format:'der',type:'spki'});
  else if(item.mode==='native-private')key=createPrivateKey({key:Buffer.from(live.witness.pkcs8Hex,'hex'),format:'der',type:'pkcs8'});
  else throw new Error(item.mode);
  const call=()=>mlDsa87KeyID(item.name??name,key);
  if(item.expected==='VALID')assert.equal(call().toString('hex'),vector.hintHex);
  else assert.throws(call,{code:item.expected});
});
