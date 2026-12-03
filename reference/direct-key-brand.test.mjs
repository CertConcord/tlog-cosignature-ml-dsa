import assert from 'node:assert/strict';
import {createPrivateKey,createPublicKey,createSecretKey,KeyObject} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {mlDsa87KeyID,snapshotEd25519LogKey} from './extension.mjs';

const vector=JSON.parse(readFileSync(new URL('../vectors/direct-key-brand.json',import.meta.url)));
const live=JSON.parse(readFileSync(new URL('../vectors/subtree-live-sign.json',import.meta.url)));
const monitor=JSON.parse(readFileSync(new URL('../vectors/monitor-witness-preflight.json',import.meta.url)));
const name=Buffer.from(vector.nameUtf8Hex,'hex').toString('utf8');
const witnessSpki=Buffer.from(vector.witnessSpkiHex,'hex');
const logSpki=Buffer.from(vector.logSpkiHex,'hex');
const publicKey=bytes=>createPublicKey({key:bytes,format:'der',type:'spki'});

function key(kind) {
  if(kind==='witness-public')return publicKey(witnessSpki);
  if(kind==='witness-private')return createPrivateKey({key:Buffer.from(live.witness.pkcs8Hex,'hex'),format:'der',type:'pkcs8'});
  if(kind==='witness-der-config')return {key:witnessSpki,format:'der',type:'spki'};
  if(kind==='witness-prototype-only')return Object.create(Object.getPrototypeOf(publicKey(witnessSpki)));
  if(kind==='ml-dsa-44')return publicKey(Buffer.from(monitor.mlDsa44SpkiHex,'hex'));
  if(kind==='symmetric')return createSecretKey(Buffer.alloc(32,0x42));
  if(kind==='log-public')return publicKey(logSpki);
  if(kind==='log-prototype-only')return Object.create(Object.getPrototypeOf(publicKey(logSpki)));
  throw new Error(kind);
}

for(const item of vector.cases)test(`direct native key helper: ${item.id}`,()=>{
  const candidate=key(item.key);
  if(item.key.includes('prototype-only'))assert(candidate instanceof KeyObject);
  const call=item.operation==='hint'
    ?()=>mlDsa87KeyID(item.name??name,candidate)
    :()=>snapshotEd25519LogKey(candidate);
  if(item.expected!=='VALID')return assert.throws(call,{code:item.expected});
  const result=call();
  if(item.operation==='hint')assert.equal(result.toString('hex'),vector.hintHex);
  else {
    assert.deepEqual(result.export({format:'der',type:'spki'}),logSpki);
    assert.notEqual(result,candidate);
  }
});
