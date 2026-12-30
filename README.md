# ML-DSA-87 Transparency Cosignatures

An experimental ML-DSA-87 extension to the C2SP subtree cosignature construction, with an explicit experimental key identifier and reproducible signature vectors.

## What this component does

A witness signs the C2SP `CosignedSubtree` structure with pure ML-DSA-87 and an empty context. The signed bytes match the ML-DSA-44 construction of the pinned C2SP `tlog-cosignature` text field for field: the 12-byte `subtree/v1` label, the cosigner name, the timestamp, the log origin, the start and end indexes and the 32-byte subtree hash. The parameter set, the 4,627-byte signature and the key identifier differ. The reference also implements the tlog-witness `add-checkpoint` exchange, monitor checkpoint retrieval and the `/sign-subtree` exchange for this signature, including RFC 6962 consistency proof verification.

The profile is experimental and selected explicitly; C2SP has assigned no ML-DSA-87 signature type. An ML-DSA-87 witness line carries a four-byte experimental key hint (draft section 2). An ML-DSA-87 log line carries the C2SP signed-note key ID under the reserved `0xff` marker (draft section 6), so an assigned type byte replaces one constant. The log's own checkpoint signature may be Ed25519 over the note text or ML-DSA-87 as the log's own checkpoint cosignature under that key ID; the reference verifies both and produces no Ed25519 signature.

A verifier can also check a stored checkpoint offline against a C2SP `tlog-policy` file. `parseTlogPolicy` reads the listed logs, witnesses, groups and quorum, and `verifyCheckpointPolicy` returns the origin, size and root when a listed log signed and the eligible cosignatures meet the quorum (draft section 7):

    const policy = parseTlogPolicy(readFileSync('trust.policy'));
    const { origin, size, root, witnesses } = verifyCheckpointPolicy(checkpoint, policy, { at, maxAge: 86400 });

This component counts ML-DSA-87 witness cosignatures by default. Pass `{ countMlDsa44: true }` as the second argument to `parseTlogPolicy` to also count ML-DSA-44. Other values except `false` and an absent setting fail with `TLOG_POLICY_SETTINGS`. With the option enabled, policy summaries and quorum results carry `mlDsa44Counted: true`. A valid excluded witness line is reported as `ALGORITHM` before time eligibility is checked. Collecting witness lines and joining checkpoints give eligible lines priority when space is short.

Both functions are in `reference/tlog-policy.mjs`. To prove that a record is in the log, `reference/tlog-proof.mjs` reads a C2SP `tlog-proof` file, which holds the index, the inclusion proof and the checkpoint (draft section 8):

    const file = parseTlogProof(readFileSync('release.tlog-proof'));
    const { index, origin } = verifyTlogProof(file, tlogLeafHash(record), policy, { at });

When the log changes from an old key to an ML-DSA-87 key, `renewTlogProof` in `reference/tlog-proof-renewal.mjs` moves a file to a later checkpoint and checks that the new tree continues the old one. The new file no longer needs the old key if the new policy does not list that key. Do this while the old algorithm is still trusted, and keep the old file if you need its witness times:

    const { file: renewedBytes } = await renewTlogProof(file, tlogLeafHash(record), oldPolicy, { checkpoint, policy: newPolicy, at, readTile });

`formatTlogProof` writes a new file. `reference/tlog-tiles.mjs` builds the proof for it from the hash tiles that a C2SP `tlog-tiles` log publishes, given the size and root of a verified checkpoint (draft section 9). The caller fetches the listed tiles and passes them as a `Map` from path to bytes:

    const tiles = requiredTiles(size, index, index + 1n);
    const { leafHash, proof } = inclusionProofFromTiles({ size, root }, index, files);

`subtreeProofFromTiles` and `consistencyProofFromTiles` do the same for `/sign-subtree` and `add-checkpoint` requests.

`reference/tile-client.mjs` fetches these files from the URL prefix of the log. If the log has removed a partial file, it takes the full one. `readTile` fits all functions below that need it, and `readEntries` gives the entry bundles for `entriesFromTiles` (draft section 9):

    const { readTile, readEntries } = createTileReader('https://log.example/a', { signal: AbortSignal.timeout(10000) });

The reader checks no hash; the functions that take the files do.

`reference/checkpoint-follow.mjs` compares a received checkpoint with the stored one of the same log. If the log signed two trees that do not fit together, the result has evidence that others can check (draft section 9):

    const { result, received, evidence } = await compareCheckpoints(stored, checkpoint, policy, { at, readTile });
    if (result === 'NEWER' && received.policy === 'MET') stored = checkpoint;

`reference/witness-views.mjs` requests the checkpoint that each witness serves to monitors and compares all of them. This finds a log that shows different trees to different witnesses (draft section 9):

    const { result, witnesses, evidence, newest } = await compareWitnessViews(stored, policy,
      { prefixes: new Map([['w1', 'https://witness.example/monitor']]), clock, maxAge: 3600, readTile, signal });

`reference/witness-collect.mjs` sends a new checkpoint to the witnesses of a `tlog-policy` file and adds verified lines within the checkpoint limits (draft section 7):

    const { note, quorumMet, witnesses } = await collectWitnessLines(checkpoint, policy,
      { clock: () => Math.floor(Date.now() / 1000), readTile, signal: AbortSignal.timeout(10000) });

If a witness signs a smaller checkpoint in the meantime, it is asked again. `attempts` limits the requests to one address. It is 4 by default. `signal` limits the time of all requests together. If the clock goes back during the call, the largest time that was read is used, so no received line is lost.

If the quorum is not met, store `note` and call again with `keepLines: true`. The timely lines stay and their witnesses are skipped. A fresh response can replace a future-dated line:

    await collectWitnessLines(note, policy, { clock, readTile, signal, keepLines: true });

`reference/subtree-collect.mjs` asks the same witnesses for signatures of one subtree, with that checkpoint as the reference, and checks a set of such signatures offline (draft section 7):

    const { subtree, signatures, quorumMet } = await collectSubtreeSignatures(note, policy, { start, end, clock, readTile, signal });
    verifySubtreeSignatures(subtree, signatures, policy).quorumMet;

`reference/witness-faults.mjs` names the listed witness keys that signed two checkpoints of one log whose statements cannot both be true: two inconsistent trees, or a smaller size at a later time (draft section 9). It works offline and needs no log signature:

    const { witnesses } = witnessFaults({ storedNote, receivedNote, computedRoot: null, proof: [] }, policy);
    // Each entry has keyName, keyIDHex, stored, received and faults. For a fork, pass the evidence of compareCheckpoints.

`reference/quorum-intersection.mjs` shows how many witness keys must sign two inconsistent checkpoints before both can pass one policy. Zero means that the log needs none. The function fails with `TLOG_POLICY_QUORUM_UNREACHABLE` if the eligible witnesses cannot satisfy the quorum (draft section 7):

    const { minKeys, minNames, first, second } = quorumIntersection(policy);

`reference/add-checkpoint-commit.mjs` answers `add-checkpoint` requests for a witness that keeps its state in a database or another asynchronous store. A cosignature is returned only after the new state is stored (draft section 4):

    const { status, body, contentType } = await commitAddCheckpoint(requestBytes, { name, publicKey, logKeys, sign, clock }, store);

Here `logKeys` and `sign` are synchronous, and a promise is a wrong value. If the signer is in another process or in hardware, `commitThenSign` stores the state before it signs, and `sign` can return a promise. It releases no cosignature if a larger size is stored when the signer answers:

    const { status, body, contentType, noteStored } = await commitThenSign(requestBytes, { name, publicKey, logKeys, sign, clock }, store);

After the state store of a witness is restored from a copy, `checkWitnessState` compares the record of a log with checkpoints that the witness has cosigned. From an older record the witness could cosign a second tree, or a smaller size after a larger one. If the record is behind, `next` is the one to store before the next answer:

    const { result, next, conflicts } = await checkWitnessState(record, cosignedNotes, { name, publicKey, logKeys }, { readTile });

`entriesFromTiles` reads log entries from the entry bundles of the same log and returns them only after each has matched its leaf hash in the tree:

    const { tiles, bundles } = requiredEntryFiles(size, start, end);
    const entries = entriesFromTiles({ size, root }, start, end, files);

`appendEntries` is for the log itself. It checks the last files of the tree against the last root of the log and gives the new root and the files to store before the next checkpoint is signed:

    const { tiles, bundles } = requiredAppendFiles(size);
    const next = appendEntries({ size, root }, entries, files);
    for (const { path, bytes } of next.files) await store(path, bytes);

`commitAppend` does the whole append for a store that the caller supplies. It stores the new state and files in one step, writes the public files and signs the checkpoint last. Each error says in `entries` whether the new entries are in the log:

    const { size, root, checkpoint, published } = await commitAppend(entries, { origin, publicKey, sign, clock },
      { read, readFile, replace, writeFile, publish });

If another call stores a larger state before the signature is complete, `checkpoint` is null. The entries are in the log, and the checkpoint of the larger size covers them. Do not add them again. If appends always overlap, no checkpoint is published, so finish one call before the next one starts. If a checkpoint is missing, make a call without entries while no append runs, except after a fork (below).

While a log changes from one ML-DSA-87 key to another, `previousKey: { publicKey, sign }` in the settings adds a line by the old key, so readers and witnesses that admit only one of the keys can use each checkpoint.

If the error says `UNKNOWN`, the call does not know whether the entries are in the log, and `previous` is the state that they were to follow. Repeat the call with the same entries and `repeat: { previous }` in the settings, with the `previous` of the last error that has one, until an answer is not `UNKNOWN`. An error can be `UNKNOWN` without `previous`, for example after a getter of `repeat` that throws. Such a call has written nothing; keep the value that you have. The entries are then added only if they are not in the log at that place.

If the process can stop during a call, also set `record`. It gets this state before each write, stores it with the entries, and returns true after it is durable. After a restart, repeat the call from the last recorded state, or as a new call if there is none. The first process must have ended. Without `record`, a `previous` from an earlier error can be out of date after a stop, and a call from it can add the entries twice.

When a tile or an entry bundle is full, the log can remove its partial files. `removablePartialFiles` names them. Give it the size of the published checkpoint, because a larger stored state can be lost in a restore. It sees only paths, and a partial entry bundle can be the last good copy of its entries. Before one is removed, `checkLogFiles` (below) must have the result `GOOD` for a tree of at least this size, in a run after the last append that wrote one of the full files:

    for (const path of removablePartialFiles(publishedSize, paths)) await removeFile(path);

After the state store is restored from a copy, `checkLogState` compares the state with checkpoints that the log has signed. An append from an older state would fork the log. If the state is behind, `next` is the one to store before the next append:

    const { result, largest, next, conflicts } = await checkLogState(state, [published, ...fromWitnesses], policy, { readFile });

If `conflicts` is not empty, the checkpoints and the state are not from one tree. Then do not go on with the steps below.

That call does not read every file. `checkLogFiles` does, and names each one that is missing or damaged. For a hash tile it also gives the right bytes if the root proves them. A damaged entry bundle needs a copy from a mirror or a backup. Run it after a restore, and before partial entry bundles are removed, while no append runs:

    const files = await checkLogFiles(largest, { readFile, onFinding: ({ path, status, bytes }) => bytes && writeFile(path, bytes) });

This example does not look at the result of `writeFile`. If files were written, run the check again: only the result `GOOD` shows that all of them are right. A method that uses `this` has to be bound before it is given as `readTile`.

`publishCheckpoint` writes the checkpoint that clients read. As far as they fit into one note, it keeps the witness lines when the log signs the same tree again and joins the lines that several processes collect. It does not replace a checkpoint that satisfies the policy by one that does not. `publish` above can call it:

    const { checkpoint, published, quorumMet, comparedWithStored } = await publishCheckpoint(
      note, policy, { clock, largerTreeNotCompared: true }, { read, replace });

Every call now requires either a `readTile` function or `largerTreeNotCompared: true`. An invalid choice gives `TLOG_PUBLISH_SETTINGS` before the store is used. With `readTile`, a larger checkpoint is compared with the stored one before it is written. A fork found by this comparison gives `TLOG_PUBLISH_FORK` and `evidence`, and writes nothing. `comparedWithStored` reports whether a successful tile comparison applies to the final attempt. A log that uses `commitAppend` can give its `readFile`. Here `publicStore` holds `read` and `replace` of the published checkpoint:

    async function append(entries) {
      let signed;
      const publish = async (state, note) => {
        signed = note;
        return (await publishCheckpoint(note, policy, { clock, readTile: readFile }, publicStore)).published;
      };
      try {
        return await commitAppend(entries, settings, { read, readFile, replace, writeFile, publish });
      } catch (error) {
        try {
          if (['TLOG_PUBLISH_FORK', 'TLOG_PUBLISH_ROOT'].includes(error.cause?.code)) await stopAppends(error.cause, signed);
        } finally { throw error; }
      }
    }

If `publish` throws, `commitAppend` fails with `TLOG_COMMIT_PUBLISH`, and `cause` is the thrown value. After a fork the new state is already stored, and every later append continues it. Make no further append, also none without entries, until a person has found out which tree is right.

`stopAppends` is a function of the log. It has to report its own failure, because the caller of `append` gets only the first error. It keeps the `evidence` in a protected place, because it holds a checkpoint that was signed and not published. `cause` is an enumerable property, so a program that writes the whole error to its log can write this checkpoint too. `TLOG_PUBLISH_ROOT` means a fork of the same size. It has no `evidence`: keep `signed` and the published checkpoint.

If the stored checkpoint of the same log has a wrong root at size zero, a larger given checkpoint gives `TLOG_PUBLISH_FORK` with evidence even without `readTile`. The call decides this before it looks at the quorum, and reads no tile for that comparison. A given checkpoint of size zero with the empty tree root gives `TLOG_PUBLISH_ROOT` without evidence in this case. A given checkpoint of size zero with the wrong root fails with `TLOG_POLICY_EMPTY_ROOT` before the store is read.

Some other forks give no error here. `publishCheckpoint` keeps the published checkpoint if the new tree is smaller, or if it is larger and has no quorum and the published one has or will reach its quorum. `published` is then false. With `largerTreeNotCompared: true`, the call skips the comparison with a stored tree of nonzero size and `comparedWithStored` is false.

If the policy asks for witnesses, look at the `witnesses` of `collectWitnessLines` too. A witness that keeps its rules and has signed another tree does not sign the fork. Status 422 is a sign of a fork, or of a fault of the witness. `WITNESS_AHEAD` says that the witness has signed a larger tree. If the log has no checkpoint of that size, this is a sign of a fork or of a restored state. If the quorum needs this witness, it is never met, and `published` stays false. Stop the appends then too, and keep the signed checkpoint, the published one and the files of the log. If the quorum is met without this witness, `publishCheckpoint` finds the fork. Give that call `readTile` too.

Of these functions, only `collectWitnessLines`, `collectSubtreeSignatures`, `compareWitnessViews` and the two of `createTileReader` open network connections.

[Draft](draft.md) defines the technical scope and limits. [Sources](sources.json) pins the upstream documents. [Cases](cases.json) identifies the positive and negative evaluation cases.

`superseded.json` gives the current expectation for replaced vector outcomes. With the recorded inputs, each case in an option group requires the given option to reach its recorded expectation, or its `now` expectation if it has a replacement. Pass `countMlDsa44` to `parseTlogPolicy` and `largerTreeNotCompared` to `publishCheckpoint`. Added result members are outside the index.

This repository can be reviewed and used independently of the CertConcord framework. It does not require the framework's authority hierarchy, operation objects or deployment. The framework selects this work through a pinned dependency and adds its own integration policy.

## Vectors and how to check them

Each vector is a JSON file under `vectors/`. `vectors/manifest.json` pins the SHA-256 of each file, and `cases.json` names every case with its expected result and vector. `npm run check` verifies those hashes and bindings, and `npm test` replays the cases through the Node reference. Each `tools/verify-*.py` script recomputes one vector family in Python without the Node reference. The `tools/build-*` scripts produced the frozen files and are not needed to check them.

Run with Node.js 24.15 or later:

    npm run check
    npm test
    python3 tools/verify-c2sp-key-id-vectors.py
    python3 tools/verify-mldsa87-log-key-vectors.py
    python3 tools/verify-subtree-extension-lines-vectors.py
    python3 tools/verify-mldsa44-verify-only-vectors.py
    python3 tools/verify-proof-boundaries-vectors.py
    python3 tools/verify-mldsa-key-id-collision-vectors.py
    python3 tools/verify-extension-log-line-vectors.py
    python3 tools/verify-witness-timestamp-order-vectors.py
    python3 tools/verify-tlog-policy-vectors.py
    python3 tools/verify-tlog-policy-mldsa87-log-vectors.py
    python3 tools/verify-tlog-policy-octets-vectors.py
    python3 tools/verify-tlog-proof-vectors.py
    python3 tools/verify-tlog-proof-renewal-vectors.py
    python3 tools/verify-tlog-tiles-vectors.py
    python3 tools/verify-tlog-entries-vectors.py
    python3 tools/verify-tile-client-vectors.py
    python3 tools/verify-tlog-append-vectors.py
    python3 tools/verify-tlog-removable-files-vectors.py
    python3 tools/verify-tlog-commit-vectors.py
    python3 tools/verify-tlog-commit-previous-key-vectors.py
    python3 tools/verify-tlog-commit-repeat-vectors.py
    python3 tools/verify-tlog-commit-record-vectors.py
    python3 tools/verify-tlog-commit-late-signature-vectors.py
    python3 tools/verify-tlog-commit-removed-file-vectors.py
    python3 tools/verify-tlog-commit-publish-cause-vectors.py
    python3 tools/verify-tlog-callback-faults-vectors.py
    python3 tools/verify-tlog-publish-vectors.py
    python3 tools/verify-tlog-restore-vectors.py
    python3 tools/verify-witness-restore-vectors.py
    python3 tools/verify-role-identifiers-vectors.py
    python3 tools/verify-key-rotation-vectors.py
    python3 tools/verify-witness-key-overlap-vectors.py
    python3 tools/verify-witness-collect-vectors.py
    python3 tools/verify-witness-collect-overlap-vectors.py
    python3 tools/verify-witness-collect-keep-lines-vectors.py
    python3 tools/verify-line-limit-quorum-vectors.py
    python3 tools/verify-witness-collect-clock-vectors.py
    python3 tools/verify-witness-collect-clock-keep-vectors.py
    python3 tools/verify-checkpoint-follow-vectors.py
    python3 tools/verify-witness-views-vectors.py
    python3 tools/verify-evidence-after-fault-vectors.py
    python3 tools/verify-entry-file-faults-vectors.py
    python3 tools/verify-quorum-algorithm-vectors.py
    python3 tools/verify-time-limits-vectors.py
    python3 tools/verify-time-limits-each-line-vectors.py
    python3 tools/verify-key-forms-vectors.py
    python3 tools/verify-number-limits-vectors.py
    python3 tools/verify-names-and-comparisons-vectors.py
    python3 tools/verify-fork-proof-limit-vectors.py
    python3 tools/verify-refusal-conditions-vectors.py
    python3 tools/verify-refusal-parts-vectors.py
    python3 tools/verify-tlog-publish-consistency-vectors.py
    python3 tools/verify-tlog-files-vectors.py
    python3 tools/verify-ed25519-small-order-vectors.py
    python3 tools/verify-subtree-collect-vectors.py
    python3 tools/verify-subtree-previous-key-vectors.py
    python3 tools/verify-quorum-intersection-vectors.py
    python3 tools/verify-add-checkpoint-commit-vectors.py
    python3 tools/verify-commit-then-sign-vectors.py
    python3 tools/verify-witness-faults-vectors.py
    python3 tools/verify-add-state-snapshot-vectors.py
    python3 tools/verify-add-state-domain-vectors.py
    python3 tools/verify-add-state-root-vectors.py
    python3 tools/verify-key-candidate-accessor-vectors.py
    python3 tools/verify-selected-key-snapshot-vectors.py
    python3 tools/verify-candidate-container-vectors.py
    python3 tools/verify-key-hint-collision-vectors.py
    python3 tools/verify-candidate-array-vectors.py
    python3 tools/verify-candidate-record-vectors.py
    python3 tools/verify-keyobject-boundary-vectors.py
    python3 tools/verify-proof-array-vectors.py
    python3 tools/verify-proof-buffer-vectors.py
    python3 tools/verify-root-buffer-vectors.py
    python3 tools/verify-response-buffer-vectors.py
    python3 tools/verify-context-root-vectors.py
    python3 tools/verify-key-hint-buffer-vectors.py
    python3 tools/verify-signature-verify-buffer-vectors.py
    python3 tools/verify-log-key-id-buffer-vectors.py
    python3 tools/verify-checkpoint-accessor-vectors.py
    python3 tools/verify-revoked-keyobject-vectors.py
    python3 tools/verify-subtree-consistency-vectors.py
    python3 tools/verify-subtree-response-auth-vectors.py
    python3 tools/verify-subtree-http-vectors.py
    python3 tools/verify-subtree-http-client-vectors.py
    python3 tools/verify-subtree-http-interop-vectors.py
    python3 tools/verify-subtree-live-sign-vectors.py
    python3 tools/verify-subtree-cross-runtime-vectors.py
    python3 tools/verify-subtree-cross-runtime-checkpoint-vectors.py
    python3 tools/verify-subtree-python-http-vectors.py
    python3 tools/verify-subtree-boundary-matrix-vectors.py
    python3 tools/verify-subtree-large-u64-vectors.py
    python3 tools/verify-subtree-large-u64-http-vectors.py
    python3 tools/verify-subtree-proof-limit-vectors.py
    python3 tools/verify-subtree-max-carriage-vectors.py
    python3 tools/verify-utf8-name-vectors.py
    python3 tools/verify-raw-utf8-request-vectors.py
    python3 tools/verify-checkpoint-signature-count-vectors.py
    python3 tools/verify-mixed-parameter-set-vectors.py
    python3 tools/verify-add-checkpoint-vectors.py
    python3 tools/verify-add-signature-snapshot-vectors.py
    python3 tools/verify-add-root-extent-vectors.py
    python3 tools/verify-native-span-vectors.py
    python3 tools/verify-monitor-checkpoint-vectors.py
    python3 tools/verify-checkpoint-timestamp-zero-vectors.py
    python3 tools/verify-future-skew-boundaries-vectors.py
    python3 tools/verify-monitor-origin-vectors.py
    python3 tools/verify-duplicate-log-key-vectors.py
    python3 tools/verify-monitor-65-vectors.py

The C2SP key-ID verifier uses only the Python standard library. The test-only Python verifiers use the `pqcrypto` 1.0.0 package. Install it in a virtual environment with the wheel hashes in `tools/requirements-cross-runtime.txt` before running them. The Python HTTP verifier starts a loopback witness peer and invokes the Node HTTP client for 25 cases. Seven cases compose admitted-key discovery with a fixed Python-signed checkpoint request: two send the exact request and five reject before any POST, including an ML-DSA-44-only registry. CI uses a separate virtual environment for these checks.

The boundary-matrix verifier also uses that test-only package. It checks a frozen 257-leaf ML-DSA-87 checkpoint and six complete positive and six negative request wires. The Node suite checks every aligned interval in 24 synthetic tree sizes on both sides of power-of-two boundaries, with one changed-byte rejection per interval. These are verification fixtures, not a deployed witness or a new C2SP type assignment.

The large-u64 verifier checks three original repeated-leaf trees at selected MTC large-consistency range sizes, with nine complete positive and six changed-byte negative request wires. The largest ordered proof has 48 hashes, within the fixed 63-line C2SP carriage. Python independently reconstructs the virtual tree, signed checkpoints and request bytes. These synthetic fixtures do not copy upstream proof hashes or assign an upstream ML-DSA-87 type.

The separate large-u64 HTTP verifier uses the 8,563-byte final-leaf request and freezes a 6,173-byte valid Python response and an equally long signature for a one-byte-different input. A real Node client sends the request to a Python peer; that peer independently authenticates the checkpoint and proof before returning frozen or fresh response bytes. The test also confirms local rejection sends no POST and a raw bad proof receives HTTP 422. This loopback peer is a test fixture with no deployed witness state or production origin admission policy.

The proof-limit vectors freeze original signed first-leaf requests at tree sizes `2^63`, `2^63+1` and `2^64−1`. Independent Python verification accepts all three mathematical consistency proofs: they contain 63, 64 and 64 hashes. The fixed C2SP transport accepts the 63-line request and rejects both valid 64-line proofs before Merkle verification. A one-byte change to the 63-line proof remains within carriage but fails consistency. This test does not relax the 63-line contract or assign an upstream ML-DSA-87 type.

The maximum-carriage vector combines a 49-character range line, 63 valid proof hashes, 255-byte origin and witness names, and one authenticated ML-DSA-87 checkpoint. Its 9,703-byte request reaches the exact 2,929-character pre-checkpoint parser bound and yields a 6,173-byte signature line. A Node loopback client and witness preserve the request bytes, reject a changed proof before sending, and return 400 or 422 for corresponding raw invalid POSTs. Node generates the frozen signatures; Python independently reconstructs the tree, proof, signed inputs and full positive and negative wires, then verifies the stored signatures under the public key. The bound applies to this selected one-signature profile, not to deployment memory or network limits.

The UTF-8 name vectors extend the experimental profile to C2SP's 1–255-byte cosigner-name and log-origin grammar. They freeze 6,339- and 6,811-byte signed requests, six complete negative request wires, a 6,173-byte authenticated response and a wrong-message response. The larger positive uses 255-byte multibyte names; negatives cover a changed origin, distinct composed and decomposed names, a Unicode space, `+`, a changed experimental key hint and a 256-byte name. Node carries the bytes through a real loopback client and witness; Python independently rebuilds the signed inputs and wires and verifies the stored ML-DSA-87 signatures. Unicode 18.0 `White_Space` is pinned for the space exclusion.

`processSignSubtreeBytes` accepts a raw HTTP request body, decodes it as strict UTF-8 and passes the text to `processSignSubtree`. Its `originKnown` and `sign` must be synchronous. Malformed UTF-8, surrogate and overlong encodings, truncated sequences, a leading byte order mark and bodies over 1 MiB return 400; a non-byte argument throws `SUBTREE_REQUEST_BYTES`. The raw vectors freeze a 6,335-byte signed request whose witness name ends in U+FFFD and five 400 bodies derived from it, including the FF byte that a lossy decoder maps to the same text. Node runs them through the API and a loopback HTTP server; Python independently rebuilds the request, checks each mutation and decoding result and verifies the stored ML-DSA-87 signatures.

While a witness changes its key, `previousKey: { publicKey, sign }` in the settings of `processSignSubtreeBytes` also serves readers that admit only the old key, which can be ML-DSA-44 or ML-DSA-87. The key of the one checkpoint line in the request signs the response. Give `processAddCheckpointBytes` the same setting, and remove both when no reader needs the old key or when it is compromised.

The raw subtree adapter vectors fix the same signed 6,335-byte request, its 6,173-byte response, a 6,336-byte shared-view wire after one invalid FF byte is appended, and a 1,048,577-byte over-limit body. The byte entry reads `originKnown` and `sign` once and decodes only the native byte span admitted before a nonzero-offset shared view grows. Five cases cover callback selection and fixed-span success plus invalid UTF-8 and over-limit rejection without signing. Node checks the adapter and the decoded-text entry; Python independently reconstructs the signed request, checks the added wire and response bytes, and verifies both stored ML-DSA-87 signatures.

The zero-size checkpoint vectors freeze three authenticated 6,337-byte subtree requests. A canonical empty root and an empty right-boundary range under a one-leaf checkpoint receive separate 6,173-byte responses. A signed zero-size checkpoint with an all-`0x55` root fails with `SUBTREE_PROOF`; the witness returns 422 without signing, and the client sends no POST. Node replays the same bytes through the raw witness and HTTP client. Python independently rebuilds the checkpoint and request bytes and verifies the stored ML-DSA-87 signatures.

The checkpoint signature-count vectors freeze a 99,468-byte checkpoint with 16 independent ML-DSA-87 cosignatures, the minimum count the pinned signed-note text requires verifiers to accept. `parseCheckpointEnvelope` accepts it and a 64-line envelope, and rejects 65 and 10,000 lines with `CHECKPOINT_SIGNATURE_LIMIT` after decoding only the root. Node checks every parsed cosignature under its key; Python independently rebuilds each envelope and verifies the 16 stored signatures.

The mixed parameter-set vector freezes one checkpoint in which the same cosigner name carries a C2SP ML-DSA-44 cosignature, with the `0x06` key ID, and an experimental ML-DSA-87 cosignature over identical `CosignedSubtree` bytes. `parseCheckpointEnvelope` returns both lines; `selectMlDsa87Key` selects only the ML-DSA-87 key, fails with `NOTE_KEY_UNKNOWN` for the ML-DSA-44 key ID, and the ML-DSA-44 signature fails verification under the selected key. Python independently recomputes both key IDs and verifies each signature with its own parameter set.

The add-checkpoint vectors freeze eighteen complete request wires against recorded witness states: five 200 exchanges with their ML-DSA-87 checkpoint cosignature lines, including a power-of-two old size, a 409 with `text/x.tlog.size`, and 400, 403, 404 and 422 rejections for each rule of the pinned tlog-witness call, including a proof for another old size and a checkpoint whose size and root disagree. Direct consistency tests check every RFC 6962 proof up to 40 leaves against a separate proof generator, cross-size substitutions and pinned size-confusion inputs. Node replays every wire, checks the Ed25519 log signatures and runs the exchanges in order through a loopback HTTP server, and `postAddCheckpoint` verifies the witness cosignature or returns the recorded size from a 409.

The monitor checkpoint vectors freeze the checkpoints a witness serves after two add-checkpoint exchanges, each with the verified Ed25519 log signature and the ML-DSA-87 witness cosignature, and five monitor paths. Node serves them over loopback HTTP and checks that the monitor client rejects a changed or missing witness cosignature, a missing log signature, another origin and a future timestamp, and that an optional `maxAge` of one hour accepts a checkpoint exactly an hour old and rejects one a second older with `MONITOR_STALE`. Python independently verifies both signatures with the RFC 8032 reference algorithm and pqcrypto and re-derives each path status.

The checkpoint timestamp-zero vector freezes a mathematically valid ML-DSA-87 checkpoint cosignature with timestamp zero and a fresh one over the same five-leaf root. The zero-timestamp signed input equals the [0, 5) subtree cosignature input and its signature authenticates as that subtree response; `verifySubtreeCheckpoint`, `verifySubtreeRequest` and `postAddCheckpoint` reject it with `CHECKPOINT_TIMESTAMP_ZERO`, and `processSignSubtree` answers 403 without signing. Python independently rebuilds both inputs and verifies both signatures. Python independently rebuilds the RFC 6962 trees and consistency proofs, verifies the Ed25519 log signatures with the RFC 8032 reference algorithm, re-derives every status and verifies the stored cosignatures.

The future-skew vectors freeze two complete monitor checkpoints and two add-checkpoint response lines, each carrying a valid ML-DSA-87 signature. At the JavaScript safe-integer maximum, one timestamp equals the exact `at + maxFutureSkew` limit and is accepted; another is one second beyond that limit and is rejected. Node sends the frozen bytes through both HTTP clients, and Python independently verifies the Ed25519 log signatures, the ML-DSA-87 signatures, all four raw responses and the exact decimal bounds.

The monitor-origin vectors freeze ten JavaScript UTF-16 inputs, the exact UTF-8 bytes and monitoring paths of four valid origins, and zero-send outcomes for six invalid origins. A 255-byte multibyte origin is accepted; 256-byte ASCII and multibyte origins, an unpaired surrogate, plus, Unicode space and a control character are rejected before hashing or HTTP. Composed and decomposed valid origins have different path bytes. Node checks a real loopback GET count and Python independently re-derives every origin byte and path.

The duplicate-log-key vectors freeze one signed `add-checkpoint` request and response, a 6,417-byte monitor note retaining one verified log signature, and the 6,541-byte historical note with that line repeated. One, two or three registrations of the same admitted log key now produce the same parseable monitor note; the repeated-line note fails duplicate-signature parsing and monitor retrieval. Node checks both notes over HTTP. Python independently rebuilds both exact notes and verifies their Ed25519 log and ML-DSA-87 witness signatures.

The monitor-65 vectors freeze 64 distinct Ed25519 log signatures and one ML-DSA-87 witness signature. The 8,018-byte add-checkpoint POST yields a 14,229-byte monitor checkpoint that preserves every verified log line and authenticates through the GET client. A 65-log-signature POST and a 66-line monitor response are rejected at their respective request and monitor bounds. Node checks real POST/GET bytes and status; Python independently derives all 64 keys and signatures and verifies the witness signature.

The monitor-key snapshot vectors freeze a 6,408-byte signed monitor note, the admitted and nonmatching Ed25519 public keys, and 12 trust decisions. Before GET, the client copies every admitted log-key name and native public key; replacing list entries or entry fields while the response is held cannot change that request's authentication result. A later GET uses the updated list. Empty, revoked or invalid key policies fail without a request; a valid policy preserves 200 and 404 handling. Node replays real held GETs, and Python independently verifies the signed bytes and initial trust decisions.

The add-log-key policy vectors freeze a 206-byte signed request, a 207-byte malformed request, a tampered signature, the 6,218-byte witness response and the 6,417-byte monitor note. For a known origin, the witness copies each admitted log-key name and native Ed25519 public key before verification. Eleven cases fix invalid policy errors, 400, 403, 404 and unchanged 200 bytes with multiple or duplicate keys. Node replays actual 200 and 403 POSTs; Python independently verifies both signature algorithms and the exact wires.

The root-CAS vectors freeze 206- and 432-byte signed requests and two unchanged 6,218-byte candidate replies. Seven cases check same-size root replacement, size change, origin mismatch, zero-size state and independent root storage. A caller compares origin, previous size, previous root and previous timestamp atomically and publishes success only after persistence. Node checks all candidate and release decisions; Python independently rebuilds proofs and signing inputs, verifies the stored signatures and checks the raw bytes and state comparisons.

The raw add-checkpoint vectors freeze a 180-byte request with a signed U+FFFD origin and log-key name, three malformed byte mutations, a leading byte order mark and a 1,048,577-byte over-limit body. `processAddCheckpointBytes` checks the native byte length, fixes the backing span before strict UTF-8 decoding and returns 400 without signing for invalid or oversized bodies. Non-byte arguments throw `ADD_CHECKPOINT_REQUEST_BYTES`; missing or noncallable `logKeys`, `latest` or `sign` callbacks, or an `at` value that is not a positive safe integer, throw `ADD_CHECKPOINT_POLICY` at this entry. Node replays the original bytes through a real POST and separately checks a nonzero-offset view whose shared backing grows during decoding; Python independently reconstructs the request bytes and signing input and verifies the stored Ed25519 and ML-DSA-87 signatures. Deployments must pass the original HTTP request bytes to the raw entry before any lossy text conversion.

The zero-root storage vectors add two authenticated 206-byte requests: a canonical empty-tree checkpoint returning the unchanged 6,218-byte witness line and a different root returning 422 without signing. The previous root occupies an independent 32-byte backing store with zero offset. The adapter computes a private canonical empty root before invoking the signer, so mutation of the publicly exported empty hash during a callback cannot change the returned old root or the empty-checkpoint comparison. Node checks backing stores and callback timing; Python independently verifies both log signatures and the stored witness signature.

The checkpoint-extension vectors freeze four small original requests, their success or rejection bytes, two subtree requests and a 1,048,576-byte POST whose signed monitor note is exactly 1,055,018 bytes. Node replays a real POST and GET at that boundary and rejects an oversized GET; Python independently reconstructs every byte and verifies the stored Ed25519 and ML-DSA-87 signatures. The witness cosignature binds the structured subtree or checkpoint fields; the log signature covers the full note text, including extensions.

The combined-capacity vectors reconstruct a 1,048,576-byte POST from one 1,040,557-byte opaque extension line and 64 distinct Ed25519 signatures. The returned 65-line monitor note is 1,055,018 bytes; Node replays the actual POST and GET, then rejects adjacent oversized POST and GET bodies. Python independently rebuilds the request and monitor bytes and verifies all 64 log signatures and the stored ML-DSA-87 witness signature. The adjacent oversized samples preserve the final LF and reuse the original signatures to test the byte limits before signature verification.

## Edition

Content is identified by commit. The `edition` label in `draft.json` advances only when the CertConcord framework selects a new revision of this component, not with each pull request. [Changes](CHANGES.md) lists what each public snapshot changes for a consumer.

Original text is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt), software under [Apache-2.0](LICENSE), and original synthetic vectors under [CC0](LICENSES/CC0-1.0.txt). Upstream material is referenced under its own terms. See [NOTICE](NOTICE) and [contributions](CONTRIBUTING.md).
