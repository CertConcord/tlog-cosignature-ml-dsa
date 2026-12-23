import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';

const source=JSON.parse(readFileSync(new URL('../vectors/key-discovery.json',import.meta.url)));
const vector={
  schemaVersion:1,
  profile:source.profile,
  sourceSpkiVector:'vectors/key-discovery.json',
  nameUtf8Hex:Buffer.from(source.name,'utf8').toString('hex'),
  keyHintHex:source.keyHint,
  spkiSha256:Object.fromEntries(Object.entries(source.keys).map(([id,hex])=>[id,createHash('sha256').update(Buffer.from(hex,'hex')).digest('hex')])),
  cases:[
    {id:'candidate-container-ordinary',kind:'ordinary',keys:['primary'],expected:'VALID'},
    {id:'candidate-container-legacy44',kind:'ordinary',keys:['legacy44'],expected:'NOTE_KEY_UNKNOWN'},
    {id:'candidate-container-active-proxy',kind:'active-proxy',keys:['primary'],expected:'NOTE_KEY_CANDIDATES'},
    {id:'candidate-container-revoked-proxy',kind:'revoked-proxy',keys:['primary'],expected:'NOTE_KEY_CANDIDATES'},
  ],
};
writeFileSync(new URL('../vectors/candidate-container.json',import.meta.url),JSON.stringify(vector,null,2)+'\n',{encoding:'utf8'});
