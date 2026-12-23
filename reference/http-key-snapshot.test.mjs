import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey} from 'node:crypto';
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {postSignSubtree} from './client.mjs';
import {postAddCheckpoint} from './add-checkpoint-client.mjs';
import {verifySubtreeRequest,verifySubtreeCheckpoint} from './transport.mjs';

const read=path=>readFileSync(new URL(path,import.meta.url));
const vector=JSON.parse(read('../vectors/http-key-snapshot.json'));
const live=JSON.parse(read('../vectors/subtree-live-sign.json'));
const sourceHash=data=>createHash('sha256').update(data).digest('hex');
for(const source of vector.sources)assert.equal(sourceHash(read('../'+source.path)),source.sha256);
assert.equal(sourceHash(Buffer.from(live.witness.pkcs8Hex,'hex')),vector.witness.privatePkcs8Sha256);
const bytes=item=>{
  const result=Buffer.from(item.utf8Hex,'hex');
  assert.equal(result.length,item.bytes);
  assert.equal(sourceHash(result),item.sha256);
  return result;
};
for(const group of Object.values(vector.wires))
  for(const item of Object.values(group))if(item && typeof item==='object' && 'utf8Hex' in item)bytes(item);

test('direct subtree verifiers retain the configured key as their sole authority',()=>{
  assert.equal(verifySubtreeRequest.length,2);
  assert.equal(verifySubtreeCheckpoint.length,2);
  const request=bytes(vector.wires.sign.request).toString('utf8');
  const checkpoint=request.slice(request.indexOf('\n\n')+2);
  const witness={name:vector.witness.name,at:vector.witness.at,publicKey:keyFor('legacy44')};
  const substitute=()=>keyFor('public');
  // The configured ML-DSA-44 key is admitted for verification only; its key ID
  // does not name the ML-DSA-87 line, and the ignored substitute cannot rescue it.
  assert.throws(()=>verifySubtreeRequest(request,witness,substitute),{code:'SUBTREE_WITNESS_KEY'});
  assert.throws(()=>verifySubtreeCheckpoint(checkpoint,witness,substitute),{code:'SUBTREE_WITNESS_KEY'});
});

function keyFor(kind) {
  const spki=Buffer.from(vector.witness.spkiHex,'hex');
  if(kind==='public')return createPublicKey({key:spki,format:'der',type:'spki'});
  if(kind==='private')return createPrivateKey({key:Buffer.from(live.witness.pkcs8Hex,'hex'),format:'der',type:'pkcs8'});
  if(kind==='der')return {key:spki,format:'der',type:'spki'};
  if(kind==='otherDer')return {key:Buffer.from(vector.witness.otherSpkiHex,'hex'),format:'der',type:'spki'};
  if(kind==='invalidDer')return {key:spki.subarray(0,-1),format:'der',type:'spki'};
  if(kind==='legacy44')return createPublicKey({key:Buffer.from(vector.witness.legacy44SpkiHex,'hex'),format:'der',type:'spki'});
  throw new Error(kind);
}

for(const item of vector.cases)test(`HTTP key snapshot: ${item.id}`,async()=>{
  const key=keyFor(item.key);
  const witness={name:item.name??vector.witness.name,publicKey:key,at:item.at??vector.witness.at};
  const group=vector.wires[item.client];
  const request=bytes(group[item.request??'request']);
  const response=bytes(group[item.response??'valid']);
  const seen=[];
  const server=createServer(async(req,res)=>{
    const parts=[];
    for await(const part of req)parts.push(part);
    seen.push({method:req.method,path:req.url,body:Buffer.concat(parts)});
    if(item.mutation==='prototype-after-post')Object.setPrototypeOf(key,Object.prototype);
    const status=item.response==='conflict'||item.response==='badConflict'?409:200;
    res.writeHead(status,status===409?{'content-type':'text/x.tlog.size'}:{});
    res.end(response);
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  try {
    const prefix=item.prefix==='bad'
      ?'http://user@127.0.0.1/witness'
      :`http://127.0.0.1:${server.address().port}/witness`;
    const call=()=>item.client==='sign'
      ?postSignSubtree(prefix,request.toString('utf8'),witness)
      :postAddCheckpoint(prefix,request.toString('utf8'),witness);
    if(item.expected==='VALID'){
      const result=await call();
      if(item.client==='sign')assert.deepEqual(result,Buffer.from(response.toString('ascii').trimEnd(),'base64'));
      else {
        assert.equal(result.status,200);
        assert.equal(result.line,response.toString('utf8'));
        assert.equal(result.timestamp,BigInt(vector.wires.add.responseTimestamp));
        assert.equal(result.signature.length,4627);
      }
    } else if(item.expected==='CONFLICT'){
      assert.deepEqual(await call(),{status:409,latestSize:7n});
    } else await assert.rejects(call,{code:item.expected});
    assert.equal(seen.length,item.posts);
    if(item.posts){
      assert.equal(seen[0].method,'POST');
      assert.equal(seen[0].path,`/witness/${item.client==='sign'?'sign-subtree':'add-checkpoint'}`);
      assert.deepEqual(seen[0].body,request);
    }
  } finally {
    await new Promise(resolve=>server.close(resolve));
  }
});

test('stable POSTs perform one pre-send subtree preflight and one native witness hint',async()=>{
  const signRequest=bytes(vector.wires.sign.request).toString('utf8');
  const addRequest=bytes(vector.wires.add.request).toString('utf8');
  const proofLine=signRequest.split('\n')[2];
  assert(proofLine.length>0);
  const hintDomain='certconcord/tlog-ml-dsa-87/v1\n';
  const originalFrom=Buffer.from;
  const originalFetch=globalThis.fetch;
  let proofReads=0,hintDerivations=0,expectedProof=0,expectedHints=0;
  const server=createServer(async(req,res)=>{
    for await(const _ of req){}
    res.writeHead(200);
    res.end(bytes(req.url.endsWith('/sign-subtree')?vector.wires.sign.valid:vector.wires.add.valid));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  try {
    Buffer.from=function(...args){
      if(args[0]===proofLine&&args[1]==='base64')proofReads++;
      if(args[0]===hintDomain)hintDerivations++;
      return Reflect.apply(originalFrom,Buffer,args);
    };
    globalThis.fetch=async(...args)=>{
      assert.equal(proofReads,expectedProof);
      assert.equal(hintDerivations,expectedHints);
      return originalFetch(...args);
    };
    const prefix=`http://127.0.0.1:${server.address().port}/witness`;
    const witness={name:vector.witness.name,at:vector.witness.at,publicKey:keyFor('public')};
    expectedProof=1;expectedHints=1;
    await postSignSubtree(prefix,signRequest,witness);
    assert.equal(proofReads,2);
    assert.equal(hintDerivations,2);
    proofReads=0;hintDerivations=0;
    expectedProof=0;expectedHints=1;
    await postAddCheckpoint(prefix,addRequest,witness);
    assert.equal(hintDerivations,1);
  }finally{
    Buffer.from=originalFrom;
    globalThis.fetch=originalFetch;
    await new Promise(resolve=>server.close(resolve));
  }
});
