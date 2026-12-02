# ML-DSA-87 Transparency Cosignatures

An experimental ML-DSA-87 extension to the C2SP subtree cosignature construction, with an explicit experimental key identifier and reproducible signature vectors.

**Draft 29.**

Draft 29 admits the selected native ML-DSA-87 witness public or private key before monitor GET. The experimental hint and response verification use one canonical public key captured for that request. Invalid witness keys fail with `NOTE_KEY_SCHEME` before a GET, and an in-flight change to the caller's original public-key prototype does not change the signed response decision. Seventeen fixed cases preserve the original 6,408-byte monitor note, public/private 200 and 404 responses, error precedence and request counts. Independent Python verification reconstructs the 115-byte signing input and checks both stored signatures.

Draft 28 admits the selected ML-DSA-87 witness key before either add-checkpoint entry invokes its signer. The admitted key supplies both final verification and the experimental hint in the returned line. Missing, Ed25519, ML-DSA-44 and DER-only keys fail without signing; valid public and private KeyObjects retain the original request and response bytes. A separate Ed25519 log-key-ID collision regression checks one valid signer and both two-key orders. Draft 27 fixes native backing, offset and admitted width for discovery hints, signing roots, request hashes, checkpoint key IDs and signature verification or encoding. Twenty-one adjacent cases preserve ordinary bytes and reject a lost source span. Draft 26 fixes the admitted 32-byte native extent of a nonzero latest state root before copying it. Growth after admission preserves the original 200 or 409 bytes; losing the full extent is a policy error. Draft 25 verifies and emits the same private copy of an add-checkpoint witness signature. A signer Buffer with a shadowed `valueOf` cannot change the 200 response or monitor note after verification. Draft 24 freezes a combined 1 MiB POST with an opaque extension and 64 distinct Ed25519 log signatures; its 65-line monitor note reaches the derived 1,055,018-byte limit and passes a real GET. Draft 23 admits nonempty opaque checkpoint extension lines and authenticates their original bytes with the Ed25519 log signature. It gives monitor GET a derived 1,055,018-byte limit so a successful maximum-size add-checkpoint POST remains retrievable. Draft 22 requires the canonical SHA-256 empty-tree root in an authenticated zero-size subtree checkpoint before accepting an empty-range proof. Draft 21 fixes each raw `/sign-subtree` request to its admitted byte span and captures the admission and signing callbacks once before decoding. HTTP listeners pass the original request body to these entries before text conversion.

[Draft](draft.md) defines the technical scope and limits. [Sources](sources.json) pins the upstream documents. [Cases](cases.json) identifies the positive and negative evaluation cases.

The Draft 28 witness-key preflight also rejects native symmetric keys and altered public-key prototypes before signing. Its positive cases compare the complete 6,417-byte monitor record with the existing fixed record. Python compares the 206-byte request with its source fixture, reconstructs the signing input and monitor record, and verifies the stored signatures.

Content is identified by commit. The `edition` label in `draft.json` names a draft series and advances with every change to a verification result or the wire format.

Draft 02 labelled commits `c5266dfe267e028b36b0e5aec14cf91193651ffa`, `fae98db0560a0676a0a7781ef56cb116643919e1` and their successors through `a6657ec6965b0446d3552a0f37b336339956f0d8`. Relative to `fae98db0560a0676a0a7781ef56cb116643919e1`, draft 03 adds: decimal range and size fields are limited to 20 digits and coerced or oversized inputs fail; admitted keys, proofs, roots, hints and signatures are read from native buffers and `KeyObject` values once; witnesses verify SHA-256 subtree consistency before signing and clients authenticate responses; a stateless `/sign-subtree` status adapter and HTTP client are added; Node and Python vectors cover cross-runtime signing, the 63-line proof bound and maximum carriage; and cosigner names and log origins accept 1–255-byte UTF-8 strings. Draft 03 also pins C2SP `mtc-tlog` v0.1.0. Draft 04 adds `processSignSubtreeBytes`, which returns 400 for raw request bodies that are not strict UTF-8. Draft 05 limits generic checkpoint envelopes to 64 signature lines. Draft 06 adds the `add-checkpoint` witness exchange with RFC 6962 consistency proofs. Draft 07 adds the witness monitor checkpoint retrieval. Draft 08 rejects zero-timestamp checkpoint cosignatures. Draft 09 adds an optional monitor checkpoint age limit. Draft 10 uses exact integer arithmetic for HTTP client future-skew limits. Draft 11 checks monitor origins before hashing or sending a GET. Draft 12 retains each verified log signature line once when a trusted key is configured more than once. Draft 13 admits a 65-line monitor response when 64 distinct log signatures and one witness signature are retained. Draft 14 captures the monitor GET's complete admitted Ed25519 log-key list before fetching. Draft 15 applies the same native-key policy to a known-origin add-checkpoint request. Draft 16 reads the latest checkpoint size once for conflict handling, proof verification and the returned state record. Draft 17 admits only unsigned 64-bit latest sizes before a conflict response or signing. Draft 18 copies the native latest state root once. Draft 19 returns that old root in the candidate record and requires an atomic size-and-root comparison before publishing success. Draft 20 admits only strict UTF-8 raw add-checkpoint bytes before parsing or signature selection. Draft 21 fixes the raw subtree adapter's admitted decode span and single-read admission and signing callbacks. Draft 22 rejects a noncanonical zero-size checkpoint root during subtree-proof verification. Draft 23 preserves opaque extension lines and aligns the monitor-only byte bound with the maximum successful POST and one witness line.

This repository can be reviewed and used independently of the CertConcord framework. It does not require the framework's authority hierarchy, operation objects or deployment. The framework selects this work through a pinned dependency and adds its own integration policy.

Run with Node.js 24.15 or later:

    npm run check
    npm test
    python3 tools/verify-add-state-snapshot-vectors.py
    python3 tools/verify-add-state-domain-vectors.py
    python3 tools/verify-add-state-root-vectors.py
    python3 tools/verify-key-candidate-accessor-vectors.py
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

The test-only Python verifiers use the `pqcrypto` 1.0.0 package. Install it in a virtual environment with the wheel hashes in `tools/requirements-cross-runtime.txt` before running them. The Python HTTP verifier starts a loopback witness peer and invokes the Node HTTP client for 25 cases. Seven cases compose admitted-key discovery with a fixed Python-signed checkpoint request: two send the exact request and five reject before any POST, including an ML-DSA-44-only registry. CI uses a separate virtual environment for these checks.

The boundary-matrix verifier also uses that test-only package. It checks a frozen 257-leaf ML-DSA-87 checkpoint and six complete positive and six negative request wires. The Node suite checks every aligned interval in 24 synthetic tree sizes on both sides of power-of-two boundaries, with one changed-byte rejection per interval. These are verification fixtures, not a deployed witness or a new C2SP type assignment.

The large-u64 verifier checks three original repeated-leaf trees at selected MTC large-consistency range sizes, with nine complete positive and six changed-byte negative request wires. The largest ordered proof has 48 hashes, within the fixed 63-line C2SP carriage. Python independently reconstructs the virtual tree, signed checkpoints and request bytes. These synthetic fixtures do not copy upstream proof hashes or assign an upstream ML-DSA-87 type.

The separate large-u64 HTTP verifier uses the 8,563-byte final-leaf request and freezes a 6,173-byte valid Python response and an equally long signature for a one-byte-different input. A real Node client sends the request to a Python peer; that peer independently authenticates the checkpoint and proof before returning frozen or fresh response bytes. The test also confirms local rejection sends no POST and a raw bad proof receives HTTP 422. This loopback peer is a test fixture with no deployed witness state or production origin admission policy.

The proof-limit vectors freeze original signed first-leaf requests at tree sizes `2^63`, `2^63+1` and `2^64−1`. Independent Python verification accepts all three mathematical consistency proofs: they contain 63, 64 and 64 hashes. The fixed C2SP transport accepts the 63-line request and rejects both valid 64-line proofs before Merkle verification. A one-byte change to the 63-line proof remains within carriage but fails consistency. This test does not relax the 63-line contract or assign an upstream ML-DSA-87 type.

The maximum-carriage vector combines a 49-character range line, 63 valid proof hashes, 255-byte origin and witness names, and one authenticated ML-DSA-87 checkpoint. Its 9,703-byte request reaches the exact 2,929-character pre-checkpoint parser bound and yields a 6,173-byte signature line. A Node loopback client and witness preserve the request bytes, reject a changed proof before sending, and return 400 or 422 for corresponding raw invalid POSTs. Node generates the frozen signatures; Python independently reconstructs the tree, proof, signed inputs and full positive and negative wires, then verifies the stored signatures under the public key. The bound applies to this selected one-signature profile, not to deployment memory or network limits.

The UTF-8 name vectors extend the experimental profile to C2SP's 1–255-byte cosigner-name and log-origin grammar. They freeze 6,339- and 6,811-byte signed requests, six complete negative request wires, a 6,173-byte authenticated response and a wrong-message response. The larger positive uses 255-byte multibyte names; negatives cover a changed origin, distinct composed and decomposed names, a Unicode space, `+`, a changed experimental key hint and a 256-byte name. Node carries the bytes through a real loopback client and witness; Python independently rebuilds the signed inputs and wires and verifies the stored ML-DSA-87 signatures. Unicode 18.0 `White_Space` is pinned for the space exclusion.

`processSignSubtreeBytes` accepts a raw HTTP request body, decodes it as strict UTF-8 and passes the text to `processSignSubtree`. Malformed UTF-8, surrogate and overlong encodings, truncated sequences, a leading byte order mark and bodies over 1 MiB return 400; a non-byte argument throws `SUBTREE_REQUEST_BYTES`. The raw vectors freeze a 6,335-byte signed request whose witness name ends in U+FFFD and five 400 bodies derived from it, including the FF byte that a lossy decoder maps to the same text. Node runs them through the API and a loopback HTTP server; Python independently rebuilds the request, checks each mutation and decoding result and verifies the stored ML-DSA-87 signatures.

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

The root-CAS vectors freeze 206- and 432-byte signed requests and two unchanged 6,218-byte candidate replies. Seven cases check same-size root replacement, size change, origin mismatch, zero-size state and independent root storage. A caller compares origin, previous size and previous root atomically and publishes success only after persistence. Node checks all candidate and release decisions; Python independently rebuilds proofs and signing inputs, verifies the stored signatures and checks the raw bytes and state comparisons.

The raw add-checkpoint vectors freeze a 180-byte request with a signed U+FFFD origin and log-key name, three malformed byte mutations, a leading byte order mark and a 1,048,577-byte over-limit body. `processAddCheckpointBytes` checks the native byte length, fixes the backing span before strict UTF-8 decoding and returns 400 without signing for invalid or oversized bodies. Non-byte arguments throw `ADD_CHECKPOINT_REQUEST_BYTES`; missing or noncallable `logKeys`, `latest` or `sign` callbacks, or an `at` value that is not a positive safe integer, throw `ADD_CHECKPOINT_POLICY` at this entry. Node replays the original bytes through a real POST and separately checks a nonzero-offset view whose shared backing grows during decoding; Python independently reconstructs the request bytes and signing input and verifies the stored Ed25519 and ML-DSA-87 signatures. Deployments must pass the original HTTP request bytes to the raw entry before any lossy text conversion.

The zero-root storage vectors add two authenticated 206-byte requests: a canonical empty-tree checkpoint returning the unchanged 6,218-byte witness line and a different root returning 422 without signing. The previous root occupies an independent 32-byte backing store with zero offset. The adapter computes a private canonical empty root before invoking the signer, so mutation of the publicly exported empty hash during a callback cannot change the returned old root or the empty-checkpoint comparison. Node checks backing stores and callback timing; Python independently verifies both log signatures and the stored witness signature.

The checkpoint-extension vectors freeze four small original requests, their success or rejection bytes, two subtree requests and a 1,048,576-byte POST whose signed monitor note is exactly 1,055,018 bytes. Node replays a real POST and GET at that boundary and rejects an oversized GET; Python independently reconstructs every byte and verifies the stored Ed25519 and ML-DSA-87 signatures. The witness cosignature binds the structured subtree or checkpoint fields; the log signature covers the full note text, including extensions.

The combined-capacity vectors reconstruct a 1,048,576-byte POST from one 1,040,557-byte opaque extension line and 64 distinct Ed25519 signatures. The returned 65-line monitor note is 1,055,018 bytes; Node replays the actual POST and GET, then rejects adjacent oversized POST and GET bodies. Python independently rebuilds the request and monitor bytes and verifies all 64 log signatures and the stored ML-DSA-87 witness signature. The adjacent oversized samples preserve the final LF and reuse the original signatures to test the byte limits before signature verification.

Original text is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt), software under [Apache-2.0](LICENSE), and original synthetic vectors under [CC0](LICENSES/CC0-1.0.txt). Upstream material is referenced under its own terms. See [NOTICE](NOTICE) and [contributions](CONTRIBUTING.md).

