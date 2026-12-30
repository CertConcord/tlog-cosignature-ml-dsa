import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const json=p=>JSON.parse(readFileSync(join(root,p),'utf8'));
assert.equal(json('draft.json').stable,false);
const edition=/^draft-(\d{2})$/.exec(json('draft.json').edition);assert(edition,'edition');
assert(readFileSync(join(root,'draft.md'),'utf8').startsWith('# ML-DSA-87 Transparency Cosignatures \u2014 draft '+edition[1]+'\n'),'draft.md edition');
assert(json('package.json').version.endsWith('-draft.'+Number(edition[1])),'package edition');
assert.equal(json('package.json').private,true);
assert.equal(new Set(json('cases.json').cases.map(x=>x.id)).size,json('cases.json').cases.length);
for(const s of json('sources.json').sources){assert(s.url.startsWith('https://'));assert(/^[a-f0-9]{64}$/.test(s.sha256));}
for(const [path,hash] of Object.entries(json('vectors/manifest.json').sha256)) {
  assert.equal(createHash('sha256').update(readFileSync(join(root,path))).digest('hex'),hash,path);
}
const ids=new Set(json('cases.json').cases.map(value=>value.id));
const caseMap=new Map(json('cases.json').cases.map(value=>[value.id,value]));
for(const file of ['vectors/quorum-algorithm.json','vectors/entry-file-faults.json','vectors/evidence-after-fault.json','vectors/line-limit-quorum.json','vectors/tlog-callback-faults.json','vectors/tlog-commit-publish-cause.json','vectors/tlog-proof-renewal.json','vectors/tlog-files.json','vectors/witness-restore.json','vectors/tlog-restore-removed-files.json','vectors/tlog-restore-null-state.json','vectors/tlog-restore-same-size.json','vectors/tlog-restore.json','vectors/tlog-publish.json','vectors/tlog-commit-removed-file.json','vectors/tlog-commit-late-signature.json','vectors/tlog-commit-record.json','vectors/tlog-commit-repeat.json','vectors/tlog-commit-previous-key.json','vectors/tlog-commit.json','vectors/tlog-removable-files-paths.json','vectors/tlog-removable-files.json','vectors/tlog-append.json','vectors/witness-faults.json','vectors/commit-then-sign.json','vectors/add-checkpoint-commit.json','vectors/quorum-intersection.json','vectors/subtree-previous-key.json','vectors/subtree-collect.json','vectors/time-limits-each-line.json','vectors/time-limits.json','vectors/witness-views.json','vectors/checkpoint-follow.json','vectors/witness-collect-clock-keep.json','vectors/witness-collect-clock.json','vectors/witness-collect-keep-lines.json','vectors/witness-collect-overlap.json','vectors/witness-collect.json','vectors/witness-key-overlap.json','vectors/key-rotation.json','vectors/role-identifiers.json','vectors/tile-client.json','vectors/tlog-entries.json','vectors/tlog-tiles.json','vectors/tlog-proof.json','vectors/tlog-policy-octets.json','vectors/tlog-policy-mldsa87-log.json','vectors/tlog-policy.json','vectors/witness-timestamp-order.json','vectors/extension-log-line.json','vectors/mldsa-key-id-collision.json','vectors/mldsa44-verify-only.json','vectors/proof-boundaries.json','vectors/subtree-extension-lines.json','vectors/mldsa87-log-key.json','vectors/c2sp-key-id.json','vectors/candidate-container.json','vectors/key-hint-collision.json','vectors/consistency-zero-root.json','vectors/consistency-proxy.json','vectors/selected-key-snapshot.json','vectors/server-key-snapshot.json','vectors/http-key-snapshot.json','vectors/ed25519-small-order.json','vectors/tlog-publish-consistency.json','vectors/refusal-parts.json','vectors/refusal-conditions.json','vectors/fork-proof-limit.json','vectors/names-and-comparisons.json','vectors/number-limits.json','vectors/key-forms.json','vectors/direct-config-import.json','vectors/direct-key-brand.json','vectors/monitor-witness-preflight.json','vectors/add-witness-preflight.json','vectors/log-key-collision.json','vectors/native-span.json','vectors/checkpoint-extensions.json','vectors/zero-checkpoint-root.json','vectors/raw-subtree-adapter.json','vectors/add-raw-utf8.json','vectors/add-zero-root-storage.json','vectors/add-state-root-cas.json','vectors/add-state-root.json','vectors/add-state-domain.json','vectors/add-state-snapshot.json','vectors/add-log-key-policy.json','vectors/monitor-key-snapshot.json','vectors/monitor-65-signatures.json','vectors/duplicate-log-key.json','vectors/monitor-origin-bounds.json','vectors/future-skew-boundaries.json','vectors/checkpoint-timestamp-zero.json','vectors/monitor-checkpoint.json','vectors/add-checkpoint.json','vectors/mixed-parameter-set-checkpoint.json','vectors/checkpoint-signature-count.json','vectors/raw-utf8-request.json','vectors/utf8-names.json','vectors/transport.json','vectors/key-discovery.json','vectors/key-candidate-accessors.json','vectors/candidate-array.json','vectors/candidate-record.json','vectors/keyobject-boundary.json','vectors/integer-boundaries.json','vectors/integer-input-types.json','vectors/request-input-types.json','vectors/transport-bounds.json','vectors/standalone-checkpoint-bound.json','vectors/sparse-proof.json','vectors/proof-buffer.json','vectors/root-buffer.json','vectors/response-buffer.json','vectors/context-root.json','vectors/key-hint-buffer.json','vectors/signature-verify-buffer.json','vectors/log-key-id-buffer.json','vectors/checkpoint-accessor.json','vectors/revoked-keyobject.json','vectors/subtree-consistency.json','vectors/subtree-boundary-matrix.json','vectors/subtree-large-u64.json','vectors/subtree-large-u64-http.json','vectors/subtree-proof-limit.json','vectors/subtree-max-carriage.json','vectors/subtree-response-auth.json','vectors/subtree-http.json','vectors/subtree-http-client.json','vectors/subtree-http-interop.json','vectors/subtree-live-sign.json','vectors/subtree-cross-runtime.json','vectors/subtree-cross-runtime-checkpoint.json','vectors/subtree-python-http-interop.json','vectors/subtree-python-http-ranges.json','vectors/subtree-python-http-discovery.json'])
  for(const vector of json(file).cases) {
    assert(ids.has(vector.id),vector.id);
    assert.equal(caseMap.get(vector.id).expected,vector.expected==='primary'?'VALID':vector.expected,vector.id);
    assert.equal(caseMap.get(vector.id).vector,file,vector.id);
  }
for(const vector of json('vectors/witness-timestamp-order.json').commitCases) {
  assert(ids.has(vector.id),vector.id);
  assert.equal(caseMap.get(vector.id).expected,vector.expected,vector.id);
  assert.equal(caseMap.get(vector.id).vector,'vectors/witness-timestamp-order.json',vector.id);
}
for(const vector of json('vectors/checkpoint-extensions.json').boundaryCases) {
  assert(ids.has(vector.id),vector.id);
  assert.equal(caseMap.get(vector.id).expected,vector.expected,vector.id);
  assert.equal(caseMap.get(vector.id).vector,'vectors/checkpoint-extensions.json',vector.id);
}
for(const vector of json('vectors/combined-capacity.json').boundaryCases) {
  assert(ids.has(vector.id),vector.id);
  assert.equal(caseMap.get(vector.id).expected,vector.expected,vector.id);
  assert.equal(caseMap.get(vector.id).vector,'vectors/combined-capacity.json',vector.id);
}
for(const vector of json('vectors/add-signature-snapshot.json').cases) {
  assert(ids.has(vector.id),vector.id);
  assert.equal(caseMap.get(vector.id).expected,vector.expected,vector.id);
  assert.equal(caseMap.get(vector.id).vector,'vectors/add-signature-snapshot.json',vector.id);
}
for(const vector of json('vectors/add-root-extent.json').cases) {
  assert(ids.has(vector.id),vector.id);
  assert.equal(caseMap.get(vector.id).expected,vector.expected,vector.id);
  assert.equal(caseMap.get(vector.id).vector,'vectors/add-root-extent.json',vector.id);
}
function walk(dir=''){for(const e of readdirSync(join(root,dir),{withFileTypes:true})){if(['.git','.runtime','node_modules'].includes(e.name))continue;const p=join(dir,e.name);if(e.isDirectory())walk(p);else{const t=readFileSync(join(root,p),'utf8');assert(!/\p{Script=Han}/u.test(t),p);assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(t),p);assert(!/github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,}/.test(t),p);}}}
walk();console.log('Draft sources, cases and publication content verified');
