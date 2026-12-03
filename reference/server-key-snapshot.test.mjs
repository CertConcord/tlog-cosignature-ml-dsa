import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,createSecretKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {processSignSubtree,processSignSubtreeBytes} from './http.mjs';

const read=path=>readFileSync(new URL(path,import.meta.url));
const vector=JSON.parse(read('../vectors/server-key-snapshot.json'));
const sha=raw=>createHash('sha256').update(raw).digest('hex');
const sources=new Map(vector.sources.map(source=>{
  const raw=read('../'+source.path);
  assert.equal(sha(raw),source.sha256);
  return [source.path,JSON.parse(raw)];
}));
const live=sources.get('vectors/subtree-live-sign.json');
const http=sources.get('vectors/http-key-snapshot.json');
const add=sources.get('vectors/add-checkpoint.json');
assert.equal(sha(Buffer.from(live.witness.spkiHex,'hex')),vector.witness.spkiSha256);
assert.equal(sha(Buffer.from(live.witness.pkcs8Hex,'hex')),vector.witness.pkcs8Sha256);
assert.equal(sha(Buffer.from(http.witness.legacy44SpkiHex,'hex')),vector.witness.legacy44SpkiSha256);
assert.equal(sha(Buffer.from(add.log.ed25519SpkiHex,'hex')),vector.witness.ed25519SpkiSha256);
const bytes=item=>{
  const result=Buffer.from(item.utf8Hex,'hex');
  assert.equal(result.length,item.bytes);
  assert.equal(sha(result),item.sha256);
  return result;
};
for(const item of Object.values(vector.wires))bytes(item);
const validResponse=bytes(vector.wires.response).toString('utf8');
const validSignature=Buffer.from(validResponse.slice(0,-1),'base64');
const badResponse=bytes(vector.wires.badResponse).toString('utf8');
const badSignature=Buffer.from(badResponse.slice(0,-1),'base64');
const proofLine=bytes(vector.wires.valid).toString('utf8').split('\n')[2];
const hintDomain='certconcord/tlog-ml-dsa-87/v1\n';

function keyFor(kind){
  if(kind==='public')return createPublicKey({key:Buffer.from(live.witness.spkiHex,'hex'),format:'der',type:'spki'});
  if(kind==='private')return createPrivateKey({key:Buffer.from(live.witness.pkcs8Hex,'hex'),format:'der',type:'pkcs8'});
  if(kind==='symmetric')return createSecretKey(Buffer.alloc(32));
  if(kind==='ed25519')return createPublicKey({key:Buffer.from(add.log.ed25519SpkiHex,'hex'),format:'der',type:'spki'});
  if(kind==='legacy44')return createPublicKey({key:Buffer.from(http.witness.legacy44SpkiHex,'hex'),format:'der',type:'spki'});
  throw new Error(kind);
}

for(const item of vector.cases)test(`server key snapshot: ${item.id}`,()=>{
  const key=keyFor(item.key);
  const request=bytes(vector.wires[item.request]);
  const input=item.entry==='text'?request.toString('utf8'):request;
  let originCalls=0,signCalls=0,proofReads=0,hintDerivations=0;
  const settings={name:vector.witness.name,publicKey:key,at:vector.witness.at,
    originKnown:()=>{
      originCalls++;
      if(item.mutation==='originKnown')Object.setPrototypeOf(key,Object.prototype);
      return item.mutation!=='unknown-origin';
    },
    sign:message=>{
      signCalls++;
      assert.equal(Buffer.from(message).toString('hex'),vector.signerInputHex);
      if(item.mutation==='sign')Object.setPrototypeOf(key,Object.prototype);
      if(item.mutation==='short-signer')return Buffer.alloc(4626);
      return item.mutation==='bad-signer'?Buffer.from(badSignature):Buffer.from(validSignature);
    }};
  const originalFrom=Buffer.from;
  let result,error;
  try{
    Buffer.from=function(...args){
      if(args[0]===proofLine&&args[1]==='base64')proofReads++;
      if(args[0]===hintDomain)hintDerivations++;
      return Reflect.apply(originalFrom,Buffer,args);
    };
    try{result=item.entry==='text'?processSignSubtree(input,settings):processSignSubtreeBytes(input,settings);}
    catch(caught){error=caught;}
  }finally{Buffer.from=originalFrom;}
  if(item.expected==='VALID'){
    assert.equal(error,undefined);
    assert.equal(result.status,200);
    assert.equal(result.body,validResponse);
    assert.equal(proofReads,item.proofReads);
    assert.equal(hintDerivations,item.hintDerivations);
  }else if(item.expected.startsWith('HTTP_')){
    assert.equal(error,undefined);
    assert.equal(result.status,Number(item.expected.slice(5)));
    assert.equal(result.body,'');
  }else{
    assert.equal(error?.code,item.expected);
    assert.equal(result,undefined);
  }
  assert.equal(originCalls,item.originCalls);
  assert.equal(signCalls,item.signCalls);
});
