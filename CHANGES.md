# Changes

What each public snapshot changes for a consumer, newest first.

## Draft 01 snapshot: an index of changed vector expectations

- `superseded.json` records replacements and groups cases whose indexed expectation requires the given option. Pass `countMlDsa44` to `parseTlogPolicy` and `largerTreeNotCompared` to `publishCheckpoint`. Added result members are outside the index. The vector files keep their original bytes.

## Draft 01 snapshot: explicit checkpoint publication consistency

- The `publishCheckpoint` interface changes. Give a `readTile` function or set `largerTreeNotCompared: true` on every call. Giving both or neither, or a `largerTreeNotCompared` that is neither undefined nor a boolean, fails with `TLOG_PUBLISH_SETTINGS` before the store is used. An undefined or false `largerTreeNotCompared` leaves `readTile` required. Change the callers before the update: a `publish` of `commitAppend` that gives neither fails with `TLOG_COMMIT_PUBLISH` after the state and the files are written, and the published checkpoint stays as it was. After the correction, call `commitAppend` without entries to try the publication again, and check `published`: a larger checkpoint can still need witness lines before it replaces the published one.
- Every result includes `comparedWithStored`. It is true when a tile comparison verified the stored tree used in the final attempt, including a reused comparison or a decision to keep that tree after comparison. With `largerTreeNotCompared: true` it is always false. A stored checkpoint with the wrong empty tree root still gives `TLOG_PUBLISH_FORK` for a larger checkpoint in either mode.

## Draft 01 snapshot: empty tree roots in checkpoint policy

- The policy check refuses a checkpoint of size zero whose root is other than the empty tree hash with `TLOG_POLICY_EMPTY_ROOT`.
- `publishCheckpoint` reports `TLOG_POLICY_EMPTY_ROOT` for a given checkpoint of size zero with the wrong root before reading the store. If the stored checkpoint of the same log has a wrong root at size zero, a larger given checkpoint gives `TLOG_PUBLISH_FORK` with evidence even without `readTile`. The call decides this before it looks at the quorum, and reads no tile for that comparison. A given checkpoint of size zero with the empty tree root gives `TLOG_PUBLISH_ROOT` without evidence in this case.

## Draft 01 snapshot: array slots, consistency inputs and request size

- `checkLogState` and `checkWitnessState` read every checkpoint slot within the original array length. An iterator cannot omit a note, and a missing slot gives the function's settings error. Evidence proofs, proof formatting, subtree signatures and removable-file paths now follow the same rule.
- `verifyConsistency` returns false for a size outside the unsigned 64-bit range or a root or proof node whose intrinsic byte length is other than 32.
- `commitAddCheckpoint` and `commitThenSign` ignore an own `byteLength` property on the request. They return 400 for a body over 1,048,576 bytes before copying it.

## Draft 01 snapshot: witness request and response validation

- `postAddCheckpoint` accepts a valid response from an admitted witness whose name contains U+FEFF. A response line with the admitted name and key ID and a decoded payload of 12 bytes or less gives `ADD_CHECKPOINT_RESPONSE` even when a valid line for that key is present.
- `compareWitnessViews` accepts Buffer keys in `prefixes`, so a caller can name witnesses using policy bytes that are not UTF-8. Two keys for the same witness fail with `WITNESS_VIEWS_SETTINGS`.
- `collectWitnessLines` reports `ADD_CHECKPOINT_REQUEST` for a request over 1,048,576 bytes before sending. `postAddCheckpoint` also reports this error before sending when the old size exceeds the checkpoint size or a proof is supplied at old size zero.

## Draft 01 snapshot: stored file pairs and monitor response errors

- If a failed read of the body in `getMonitorCheckpoint` has a `code` that starts with `MONITOR_` or one that is neither a string nor a number, the `cause` of the error `MONITOR_RESPONSE` is undefined. Before, it was that value.
- A state store could keep an entry bundle without its level 0 tile, or the tile without its bundle, and `commitAppend` could continue. A call that reads such a state now fails with `TLOG_TILES_MISSING`, unless another check of the stored files fails first, until the missing file is back in the stored state.

## Draft 01 snapshot: a quorum counts ML-DSA-87 cosignatures

- A policy counts only ML-DSA-87 witness cosignatures by default. Set `countMlDsa44: true` in the second argument to `parseTlogPolicy` to retain the previous count. With the default count, `publishCheckpoint` can replace a stored checkpoint whose quorum depended on ML-DSA-44 cosignatures with a larger checkpoint that has no quorum. The parser reports a non-boolean value, or `null` as the settings, as `TLOG_POLICY_SETTINGS`. A valid excluded line appears in `notCounted` with `ALGORITHM`, ahead of the time checks.
- Collecting witness lines and joining checkpoints give eligible lines priority when space is short. `quorumIntersection` uses eligible witnesses and reports `TLOG_POLICY_QUORUM_UNREACHABLE` when they cannot satisfy the quorum.
- With the option enabled, `mlDsa44Counted: true` appears in the policy summary, checkpoint and proof verification results, `TLOG_POLICY_QUORUM_NOT_MET` details, subtree signature collection and verification, witness cosignature collection, checkpoint publication, and quorum intersection. It also appears beside `policy` in the `stored`, `received` and `newest` comparison objects.

## Draft 01 snapshot: a repeated append does not depend on other entries

- A call of `commitAppend` with `repeat` reads its entries from the entry bundles. If another entry in one of these bundles was wrong, the call failed with `TLOG_TILES_ENTRY_HASH` and UNKNOWN, although its own entries were right. If the bundle is full and can be split into 256 entries, only the entries of the call are now compared with their hashes. Files of the state that are not written yet are still checked as a whole.
- If the checkpoint fits into 1,048,576 bytes and the whole request does not, `encodeSubtreeRequest` fails with `SUBTREE_REQUEST`. Before, it returned a text that `parseSubtreeRequest` refuses.

## Draft 01 snapshot: a fault does not hide a fork that was found

- `checkWitnessState` and `checkLogState` compare several checkpoints. If a tile or a file for one of them could not be read, was missing or was wrong, the call failed, also if another checkpoint showed a conflict. The call now compares the others too, so it can read more files after a fault. It gives `INCONSISTENT` if there is a conflict, and the same error as before if there is none.
- `compareWitnessViews` failed with `WITNESS_VIEWS_CLOCK` if the clock failed at one response, and the checkpoints received were lost. It now compares them first and gives `INCONSISTENT` if there is a fork. The new code `WITNESS_VIEWS_CLOCK` in `witnesses` names a view for which the clock failed. Without a fork the call fails with the same error as before, but only after the comparison.
- If `logKeys` lists a key twice, `checkWitnessState` could give a `monitorNote` with the same line twice, which monitors refuse. Each line is now there once.

## Draft 01 snapshot: a full checkpoint keeps the lines that the quorum needs

- If not all received witness lines fit into a checkpoint, `collectWitnessLines` adds them in policy order as before. If the checkpoint then does not satisfy the policy although all received lines would, it now adds the lines that the quorum needs first. Before, `quorumMet` was false in this case. If the limits of lines and of bytes are both in the way, a set that fits can still be missed.
- If the lines of two checkpoints of one size do not fit into one note, `publishCheckpoint` could write a joined note that does not satisfy the policy although the given one does. It now uses the one of the joined, the stored and the given note that satisfies the policy first. If this is the given note, the lines that only the stored one had are lost.
- `publishCheckpoint` failed with `TLOG_POLICY_LOG_SIGNATURE_REQUIRED` if the joined note had no space for the only log line that counts. It now uses the stored or the given note.
- The first two need a checkpoint near 64 signature lines or 1,048,576 bytes, and the third one near 1,048,576 bytes.

## Draft 01 snapshot: a promise from a synchronous callback is a wrong value

- If `logKeys`, `latest`, `originKnown`, `lookup` or a synchronous `sign` gives an ordinary promise that is rejected, the rejection is no longer left unhandled. The error of the function is the same as before, except as the next line says. An `async` signer was one way to get this. The draft names the functions whose signer must be synchronous.
- `processAddCheckpoint` and `processAddCheckpointBytes` refuse a promise from `latest` with `ADD_CHECKPOINT_POLICY`, also if the promise has the members of a state. Before, it used these members.

## Draft 01 snapshot: files of a stopped append are checked before they are written

- If an append stops after its state is stored, the next `commitAppend` writes the files of that state. It now compares them with each other first, and fails with a `TLOG_TILES` error if two do not fit. The draft says which faults this cannot show. Before, a damaged full tile or full entry bundle was written to its public path, and the log signed without an error. To look for such files in an existing log, call `checkLogFiles`.
- `commitAddCheckpoint` and `commitThenSign` read each method of the store once.
- `publishCheckpoint` could replace a checkpoint that satisfies the policy by one of the same size that satisfies it only later, if the lines of both do not fit into one note. It now keeps the stored one, also if the quorum of that one is only reached before the other.
- When `publishCheckpoint` decides whether a stored quorum can be met later, it counts witness times up to 2^53 - 1 plus `maxFutureSkew`. Before, `maxFutureSkew` was left out.

## Draft 01 snapshot: a getter or a clock that throws cannot hide the state of an append

- If a getter of `settings` other than that of `repeat` threw in a call of `commitAppend` with `repeat`, the error had `entries` NOT_COMMITTED, although the entries could be in the log. A caller that then added them again had them twice. The error now has UNKNOWN and `previous`. If the getter of `repeat` itself throws, the error has UNKNOWN and no `previous`.
- If an entry cannot be read, because its getter throws or its buffer was transferred, `commitAppend` and `appendEntries` fail with `TLOG_TILES_ENTRIES` and the `index`. Before, the caller got the thrown value. If that was a frozen error, null or undefined, `entries` and `previous` were lost.
- If `clock` throws, `commitAddCheckpoint` and `commitThenSign` fail with `ADD_CHECKPOINT_POLICY`. Before, the caller got the thrown value.
- If a `clock` gives an ordinary promise that is rejected, the function fails as before, and the rejection is no longer left unhandled.
- `commitAppend` and `checkLogState` do not call methods of the array `files` of a state. A Proxy in its place, or a hole in it, fails with the error for a wrong state.
- `compareWitnessViews` reports `WITNESS_ABORTED` whatever the reason of the abort is. Before, a reason with a code that starts with `MONITOR_` gave `MONITOR_RESPONSE`.

## Draft 01 snapshot: the caller of an append gets the evidence of a fork

- If `publish` throws, the error `TLOG_COMMIT_PUBLISH` of `commitAppend` has the thrown value as its `cause`. Before, a log that calls `publishCheckpoint` there with `readTile` got no evidence when it had signed a fork, and the error looked like a failed write.
- Look at `error.cause?.code`. After `TLOG_PUBLISH_FORK` or `TLOG_PUBLISH_ROOT`, make no further append, also none without entries, until a person has found out which tree is right. Keep the `evidence` of `TLOG_PUBLISH_FORK`, and keep it out of ordinary log files: it holds a checkpoint that was not published. `TLOG_PUBLISH_ROOT` has none, so keep the checkpoint that `publish` got.
- If `clock` throws, `commitAppend` fails with `TLOG_COMMIT_CLOCK`. Before, it gave the error of the clock with added members. If it threw a frozen error, null or undefined, the caller did not see whether the entries were in the log.
- If `clock` throws, `publishCheckpoint` fails with `TLOG_PUBLISH_CLOCK`. Before, the caller got the thrown value.
- Some forks stay without an error, for example a smaller tree, or a larger one that has no quorum yet when the published checkpoint has one. The draft names them, and the results of witnesses that are a sign of a fork.

An `AbortSignal` is now checked before it is used:

- All functions with a `signal` refuse an object that only inherits from a signal or from `AbortSignal.prototype`, a Proxy of a signal, and a signal with an own accessor property. Before, such a value was used, failed at its first use, or ran code of the caller. A real signal whose prototype was replaced by one that inherits from `AbortSignal.prototype` was accepted and is refused now. `postSignSubtree`, `postAddCheckpoint` and `getMonitorCheckpoint` have the new errors `SUBTREE_SIGNAL`, `ADD_CHECKPOINT_SIGNAL` and `MONITOR_SIGNAL` for it.

## Draft 01 snapshot: offline proofs move to a new log key

- `renewTlogProof` is new. It moves a `tlog-proof` file to a later checkpoint of the same log. The new file stays valid when a verifier removes the old ML-DSA-44 or Ed25519 log key, if the new policy does not list the old key. With a policy that lists both log keys, the new file can still need the old one. Before, a caller had to build the new file from its parts, and a fork that did not change the entry itself was not seen.
- Renew files while the old algorithm is still trusted. The witness lines of the old checkpoint are not carried over, so keep the old file if you need their times. Lines that the new checkpoint has stay in the new file.
- The error `TLOG_PROOF_RENEWAL_FORK` has evidence for `verifyInconsistency`. Check it with a policy that lists the old and the new log key.
- `renewTlogProof` may be given one buffer for all tiles.

## Draft 01 snapshot: a check of all files of a log

- `checkLogFiles` is new. It finds missing and damaged files of a tiled log, and gives the right bytes of a hash tile if the root proves them. Call it after a restore, after `checkLogState`. Before, a log with a lost or damaged full file could sign and publish, and only readers of its entries found the fault.
- Do not remove partial entry bundles before this check has the result `GOOD` for a tree of at least the size that you give to `removablePartialFiles`, in a run after the last append that wrote one of the full files. `removablePartialFiles` looks only at paths, and a partial bundle can be the last good copy of its entries.
- A damaged entry bundle cannot be computed again. It needs a copy from a mirror or a backup.

## Draft 01 snapshot: a reader of tiles cannot change the names in a comparison

- `compareWitnessViews` gives `readTile` a copy of the name of the witness. Before, a `readTile` that changed the bytes of `source` also changed the names in `witnesses`, `evidence`, `unverified` and `newest`. The result and the signed notes in the evidence were not affected.
- The draft now says that each call of `readTile` or `readFile` gives a buffer of its own. Only `publishCheckpoint` and `checkLogFiles` may be given one buffer for all files.
- New tests change each value that a callback got or gave, at several times after the call.

## Draft 01 snapshot: a check for forks before a checkpoint is published, and limits of long comparisons

- `publishCheckpoint` accepts an optional `readTile`. With it, a larger checkpoint is compared with the stored one before it is written. A fork fails with `TLOG_PUBLISH_FORK` and has evidence for `verifyInconsistency`. A tile that is missing or wrong fails with `TLOG_PUBLISH_TILE`. In both cases nothing is written.
- Without `readTile`, `publishCheckpoint` works as before and does not find such a fork. A value of `readTile` that is not a function, also null, is now refused with `TLOG_PUBLISH_SETTINGS`.
- `compareWitnessViews` lets other work run after each comparison of two checkpoints. Before, wrong tiles for many checkpoints could stop the process for the whole comparison.
- `compareWitnessViews` accepts an optional `compareSignal`, which ends the comparison and keeps the evidence found until then. `signal` still ends the requests only.
- A checkpoint with very many extension lines is read faster. The results are the same.

## Draft 01 snapshot: tests of single parts of a condition

- New tests check 76 single parts of conditions, such as the limit of 64 signature lines that makes `publishCheckpoint` keep a checkpoint with a quorum, or an abort reason that has a code of the clients. The code already gave these results, but no test failed when one of these parts was removed. The code is unchanged.

## Draft 01 snapshot: Ed25519 points of small order

- The component is stricter for Ed25519 log keys and signatures. A log key of small order is refused when it is admitted, with `VERIFIER_KEY`, `MONITOR_POLICY`, `ADD_CHECKPOINT_POLICY` or `WITNESS_RESTORE_SETTINGS`. A log signature whose `R` has small order is invalid. Before, the result depended on the version of Node: 24.15.0 accepted both and 24.22.3 refused the signatures. Keys and signatures with points of mixed order are accepted as before.
- If the checkpoint that a log has published has such a signature, `publishCheckpoint` fails with `TLOG_PUBLISH_STORED`. Do not delete the stored checkpoint. Section 9 of the draft now has the steps to repair it.
- The draft said that someone has to remove a stored checkpoint with a fault. This was wrong: it must not be deleted, because a smaller checkpoint could then be published.
- New vectors check 156 cases. They include a log line with one changed bit at each entry. The code refused such a line before too, but no test failed when the signature check for `compareCheckpoints`, `verifyInconsistency`, `compareWitnessViews` and `checkLogState` was removed.
- The new file `superseded.json` lists cases in earlier vectors whose expectation a later change replaced. It has no entries now.

## Draft 01 snapshot: tests of conditions that refuse input

- New tests check 26 conditions that refuse input, such as a reply with one more character after the last line, or a promise as the answer of `originKnown`. The code already refused this input, but no test failed when one of these conditions was removed. The code is unchanged.

## Draft 01 snapshot: evidence of a fork with a proof of 65 hashes

- `verifyInconsistency` and `witnessFaults` accept a proof of up to 65 hashes. The limit was 64, so they refused valid evidence with `CHECKPOINT_FOLLOW_EVIDENCE` if the larger tree had more than 2^63 leaves and the proof had 65 hashes. `compareCheckpoints`, `compareWitnessViews`, `checkWitnessState` and `checkLogState` already returned such evidence.
- A party with an earlier version still refuses this evidence.
- New vectors check 137 calls: forks between trees of up to 2^64-1 leaves, and key IDs that differ in one byte.

## Draft 01 snapshot: tests of names, comparisons and stored records

- New vectors check 196 calls. Their input has a signature line with another name under the same key ID, a value that is smaller or larger than the one it must equal, or a record of a store that has a wrong form. The code is unchanged.
- The draft now says which form the stored record of a witness must have. The code already required it.

## Draft 01 snapshot: tests at the limits of numbers and lengths

- New vectors check 147 calls whose input is at a limit of a number or a length, or one step beyond it, such as a signature that is one byte short or long, a root of 33 bytes and an old size of 2^64. The code is unchanged.

## Draft 01 snapshot: the forms of a key that mlDsa87KeyID accepts

- `mlDsa87KeyID` is stricter. It accepts a `KeyObject`, or an object with exactly the own members `key` (a `Buffer` or `Uint8Array` with one DER SPKI), `format: 'der'` and `type: 'spki'`. It now refuses with `NOTE_KEY_SCHEME` other inputs that it accepted: PEM text (public key, private key or certificate), a JWK, a raw public key, a DER private key, a private `KeyObject` inside an object, further bytes after the SPKI, DER in an `ArrayBuffer` or a `DataView`, and an object with a further member, an accessor or a member on its prototype. DER in another typed array is refused too.
- `postAddCheckpoint` refuses the same inputs before it sends the request. Before, it sent the request and then failed on a response with status 200.
- `verifySubtreeCheckpoint` and `verifySubtreeRequest` accept a `KeyObject` only, as before. For a refused form of a key whose key ID is not in the line, the code is now `NOTE_KEY_SCHEME`, not `SUBTREE_WITNESS_KEY`.
- To use another form, import it first: `mlDsa87KeyID(name, createPublicKey(input))`. For a certificate, check the certificate first.

## Draft 01 snapshot: tests of the time limits with several keys

- New vectors check `maxFutureSkew` and `maxAge` with three log keys and three witnesses, after refused writes in `publishCheckpoint`, and near 2^53. The code is unchanged.

## Draft 01 snapshot: a clock that goes back while earlier witness lines are kept

- New vectors check `collectWitnessLines` with `keepLines` and a clock that goes back. The code is unchanged.
- The draft now says that `clock()` is read for a response with status 200 only, not for a 409.

## Draft 01 snapshot: the time limit of a sign-subtree request

- The draft now gives the time limit of the checkpoint in a `/sign-subtree` request: a signature later than `at` plus `maxFutureSkew` is refused, with 30 seconds if the setting is not given. The code already did this and is unchanged.

## Draft 01 snapshot: appends to a tiled log, their repetition after a lost result or a stop, its published checkpoint, a change of its key, restored states of a log or a witness, and overlapping or continued collections of witness lines

- `appendEntries` in `reference/tlog-tiles.mjs` is new; it takes new log entries and gives the new root and the `tlog-tiles` files to store for them.
- `requiredAppendFiles` lists the old files that it needs; they are checked against the last root, and a full file where a partial one is required is refused.
- `commitAppend` in `reference/tlog-commit.mjs` is new; it stores the new state with the new files in one step, then writes the public files and signs the checkpoint with the ML-DSA-87 log key.
- Two calls at the same time do not overwrite files of each other, and a later call finishes the files of one that stopped.
- Each error of `commitAppend` says whether the new entries are in the log, are not, or whether this is unknown; a call without entries finishes an append whose entries are in the log.
- An `UNKNOWN` error of `commitAppend` has `previous`, the state that the entries were to follow; a call with the same entries and `repeat: { previous }` adds them only if they are not in the log at that place.
- `commitAppend` accepts an optional `record(previous)`, which stores that state before each write; a process that stopped repeats the call from the last recorded state and does not add its entries twice.
- If `record` does not return true, the state is not written and the error is `TLOG_COMMIT_RECORD`.
- Without `record`, a process that stops during a call cannot tell whether its entries are in the log, and a `previous` from an earlier error can then be out of date; a call from it can add the entries twice.
- If a larger state is stored before the signature is complete, `commitAppend` succeeds with `checkpoint: null` and publishes nothing, because the checkpoint of the larger size covers the entries.
- A slow log signer can still sign a smaller size after a larger one, and `commitAppend` does not release that signature; to prevent it, finish one call before the next one starts.
- If appends always overlap, each one gets `checkpoint: null` and no checkpoint is published; finish one call before the next one starts, or make a call without entries while no append runs.
- `commitAppend` accepts an optional `previousKey: { publicKey, sign }`; while a log changes its ML-DSA-87 key, each checkpoint then has a line of the new and the old key with one time.
- If one of the two keys fails, `commitAppend` publishes nothing; an old key that is an ML-DSA-44 or Ed25519 key is refused.
- During a change of the log key, list both log keys in the policies for `publishCheckpoint` and `collectWitnessLines`.
- `removablePartialFiles` in `reference/tlog-tiles.mjs` is new; it names the partial files that a log can remove because their full files belong to the published checkpoint.
- Pass it the size of the published checkpoint, not that of the state; otherwise a log whose state store is restored can miss the files that it has to continue from.
- `createTileReader` in `reference/tile-client.mjs` is new; it fetches hash tiles and entry bundles from the prefix of a log and takes the full file if the log answers 404 or 410 for a partial one.
- Its `readTile` fits `compareCheckpoints`, `compareWitnessViews`, `collectWitnessLines`, `collectSubtreeSignatures` and `checkWitnessState`; it checks no hash, and these functions do.
- Answer 404 or 410 for a partial file that the log removed; another status, also 403, is an error for this reader.
- If an old file is missing and a larger state is stored, `commitAppend` starts again from that state, up to `attempts`; if the state is the same, the error is still `TLOG_TILES_MISSING`.
- `publishCheckpoint` in `reference/tlog-publish.mjs` is new; it writes the checkpoint that clients read and joins the witness lines of two checkpoints of one tree.
- After a checkpoint that satisfies the policy is published, `publishCheckpoint` writes only ones that satisfy it and have no smaller size; `publish` of `commitAppend` can call it.
- `publishCheckpoint` does not check that a larger checkpoint is consistent with the stored one, so it does not find a fork over two sizes; `compareCheckpoints` shows it to a client that has the earlier checkpoint.
- `checkLogState` in `reference/tlog-restore.mjs` is new; after the state store is restored, it shows whether the state is older than a signed checkpoint and gives the state to continue from.
- If two given checkpoints have one size and different roots, `checkLogState` shows them as evidence without reading a file.
- `checkLogState` compares the state with the checkpoints that it gets; it cannot find a signed checkpoint that is not among them, and a log that continues without the largest one can still fork.
- `checkWitnessState` in `reference/witness-restore.mjs` is new; after the state store of a witness is restored, it compares the record of a log with checkpoints that the witness cosigned and gives the record to continue from.
- `checkWitnessState` cannot know of a cosigned checkpoint that it does not get; a witness that cannot be sure that it has the largest and the latest one should continue under a new name with a new key.
- `processSignSubtree` and `processSignSubtreeBytes` accept an optional `previousKey: { publicKey, sign }`, so a witness that changes its key can sign subtrees for readers of the new and of the old key; without it, all results are the same.
- The key of the checkpoint line in the request signs the response; a line of the old key never gets a signature of the new one.
- Set the same `previousKey` for `add-checkpoint` and `/sign-subtree`, and remove both when no reader needs the old key or when it is compromised; its earlier subtree signatures stay valid for readers that still admit it.
- `collectWitnessLines` asks a witness again if the size that it reports has grown but is not above the checkpoint; before, it gave up after two requests, and collections that overlapped could all miss the quorum.
- The new setting `attempts` of `collectWitnessLines` limits the requests to one address; it is 4 by default, and `attempts: 2` gives the earlier limit.
- If a later request finds a size above the checkpoint, the result is now `WITNESS_AHEAD` instead of `WITNESS_CONFLICT`.
- With the new setting `keepLines: true`, `collectWitnessLines` accepts the note of an earlier call, keeps its verified witness lines and asks only the other witnesses; without it, a note with such a line is refused as before.
- `collectWitnessLines` uses the largest time that it has read in the call; before, a clock that was set back could fail the call after the witnesses had signed, and their lines were lost.
- A line that was refused with `ADD_CHECKPOINT_RESPONSE_TIME` after such a step back is now accepted; if one value of `clock` is too large, lines up to that time plus `maxFutureSkew` are accepted for the rest of the call.
- After a first checkpoint with a quorum is published, `publishCheckpoint` does not store the lines of an incomplete collection; store its note and continue with `keepLines`.
- The caller supplies the stores; each compare and write must be atomic and durable for all processes of the log or the witness.
- The other functions are the same; of the existing vectors, only the case `witness-collect-second-conflict` changes, which now sets `attempts: 2` and has the same result.

## Draft 01 snapshot: witness state stored before the signature, and witness faults

- `commitThenSign` in `reference/add-checkpoint-commit.mjs` is new; it answers an `add-checkpoint` request and signs only after the new state is stored.
- If a signer signs and its answer is lost, this function refuses a tree that contradicts the signed one.
- `sign` can return a promise, for a signer in another process or in hardware.
- The state is read again after the signature; if a larger size is stored by then, the answer is a 409 with that size and no cosignature.
- The store needs a third method, `publish`, for the monitor checkpoint; `noteStored` is true only if the store confirms that it took the note.
- After a signer fault, a 409 can give the size of a checkpoint without a released cosignature; a client that continues from it gets one.
- `commitAddCheckpoint` is the same and is enough for a signer in the same process.
- `witnessFaults` in `reference/witness-faults.mjs` is new; it lists the witness keys of a policy that signed two checkpoints, with `INCONSISTENT_TREES` or `SMALLER_LATER` if their two statements cannot both be true.
- It works offline and without a log signature, and a line that does not verify leaves out that key only.
- The other functions and the existing vectors are the same.

## Draft 01 snapshot: witness state stored before the answer

- `reference/add-checkpoint-commit.mjs` is new; `commitAddCheckpoint` answers an `add-checkpoint` request for a witness whose state is in an asynchronous store.
- A 200 is returned only after the store has compared the old record and made the new one durable.
- A request that loses to another one is processed again with the new state, four times by default, and then fails with `ADD_CHECKPOINT_BUSY`.
- A fault of the store or a wrong record gives `ADD_CHECKPOINT_STORE` and never a cosignature.
- The caller supplies the store; its compare and write must be atomic and durable for all processes that use the witness key.
- The witness still signs before the write, so a signer can have made a signature that no client received.
- The existing functions and vectors are the same.

## Draft 01 snapshot: intersection of two quorums of a policy

- `reference/quorum-intersection.mjs` is new; `quorumIntersection` gives the least number of listed witness keys that must sign both of two inconsistent checkpoints before both can pass one `tlog-policy` file.
- The value is zero for quorums such as two of four, where the log needs no witness that signs both.
- The result includes two sets of witness keys that meet the quorum and have only that number in common.
- `minNames` counts several keys of one witness once, or is null if the policy spreads them.
- The numbers apply to readers with the same policy and do not show whether witnesses are independent.
- Draft section 5 now says what listing the old and the new key of a witness does to a majority quorum.
- The existing functions and vectors are the same.

## Draft 01 snapshot: subtree signatures from the witnesses of a policy

- `reference/subtree-collect.mjs` is new; `collectSubtreeSignatures` asks each witness of a `tlog-policy` file for its signature of one subtree.
- Each request has the line of one witness key only, so the checkpoint that `collectWitnessLines` returns can be used as it is.
- The range, the tiles and the limit of 63 proof hashes are checked before the first request.
- The result has the verified signatures in policy order, one record for each witness and the quorum result.
- `verifySubtreeSignatures` checks such signatures offline; it does not show that the subtree belongs to a checkpoint.
- The quorum for subtree signatures is a rule of this component and does not replace the cosigner requirements of an MTC relying party.
- The existing functions and vectors are the same.

## Draft 01 snapshot: checkpoints that witnesses serve to monitors

- `reference/witness-views.mjs` is new; `compareWitnessViews` requests the monitor checkpoint of each witness and compares all of them with the stored checkpoint and with each other.
- The result is `CONSISTENT`, `INCONSISTENT` with evidence for `verifyInconsistency`, or `INCOMPLETE` if a view or a tile is missing or not valid.
- The caller supplies the monitoring prefixes; the URLs in a tlog-policy file are not used.
- A view with a missing, damaged or stale witness line can still prove a fork, but it never gives `CONSISTENT`.
- `readTile` of this function gets the path and the checkpoint that the tile is for.
- `compareCheckpoints` and `verifyInconsistency` now read checkpoints with up to 65 signature lines instead of 64; the policy result of one with 65 lines is `CHECKPOINT_SIGNATURE_LIMIT`.
- Other results and codes of the existing functions are the same.

## Draft 01 snapshot: checkpoint comparison and evidence of a fork

- `reference/checkpoint-follow.mjs` is new; `compareCheckpoints` compares a received checkpoint with the stored one of the same log and returns `SAME`, `NEWER`, `OLDER` or `INCONSISTENT`.
- It reads the hash tiles of the larger tree through `readTile`; a tile that is missing or wrong is an error and gives no result.
- A policy failure, such as a missing quorum, is reported for each checkpoint and does not stop the comparison; each one needs a valid log signature.
- An `INCONSISTENT` result has evidence that `verifyInconsistency` checks without tiles.
- The error codes that begin with `CHECKPOINT_FOLLOW_` are new and come only from these two functions.
- Results and codes of the existing functions are the same.

## Draft 01 snapshot: witness lines collected under a policy

- `reference/witness-collect.mjs` is new; `collectWitnessLines` sends a log's checkpoint to the witnesses of a tlog-policy file and adds the lines that verify.
- Witnesses with one submission URL get one request, and a URL gets a second request only after a 409 with a size that the checkpoint can prove.
- The caller supplies `clock`, `readTile` and `signal`; when the signal fires, the call returns with the lines received so far.
- One failed witness does not stop the others, and a quorum that is not met is a result with a record for each witness, not an error.
- The result codes that begin with `WITNESS_` are new and come only from this function.
- Results and codes of the existing functions are the same.

## Draft 01 snapshot: two witness keys in one response

- `processAddCheckpoint` and `processAddCheckpointBytes` accept an optional `previousKey: { publicKey, sign }`, so a witness that changes its key can return the lines of the new and the old key in one response.
- The old key may be ML-DSA-44 or ML-DSA-87; with an ML-DSA-44 key the component asks the caller's signer for an ML-DSA-44 cosignature, verifies it and returns it.
- Without the setting, signer calls, responses, result codes and records are the same.
- With the setting, a response has both lines or the call fails, and there is one record for both.
- If both lines do not fit in the monitor checkpoint limits of 65 signature lines and 1,055,018 bytes, the result is 400 and no signer is called.
- A signer that keeps its own record must allow the same checkpoint to be signed again, because the second signer can fail after the first has signed.
- Remove `previousKey` after the last client and monitor admits the new key; `/sign-subtree` still uses one key.

## Draft 01 snapshot: order of a key change

- Code, result codes, formats and the results of existing inputs are the same.
- Draft section 5 gives a tested order for changing a log or witness key to ML-DSA-87: a monitor admits both log keys before the first witness changes and removes the old one after the last.
- While a verifier admits both keys, a signature by the old key alone is enough.
- A new witness key must continue the stored state of the old one, so `latest` returns the same size, root and time for both.
- A tlog-policy group that lists two keys of one witness counts it twice; put both keys in an `any` group to count it once.

## Draft 01 snapshot: identifiers of log and witness lines

- The edition label is `draft-01` and the package version is `0.0.0-draft.1`; the pinned sources are the same.
- Result codes, formats, signed bytes and the results of existing inputs are the same.
- An ML-DSA-87 log line carries the key ID of draft section 6 and an ML-DSA-87 witness line the key hint of section 2; an implementation that followed the earlier last sentence of the key ID paragraph in section 6 must use the key ID for log lines.
- An identifier does not prove the role in which a signature was made, so admit each key as a log or as a witness, never as both.
- The bytes that an ML-DSA-87 log line signs and its section 6 key ID have not changed since the first public snapshot.
- If C2SP assigns a type byte to ML-DSA-87, the section 6 key ID and the verifier keys change and the signed bytes do not.

## Draft 00 snapshot: proofs and entries from tlog-tiles files

- `reference/tlog-tiles.mjs` is new and works on tile files that the caller has fetched.
- `requiredTiles` lists the hash tiles for a range, and `inclusionProofFromTiles`, `subtreeProofFromTiles` and `consistencyProofFromTiles` build proofs from them under a verified size and root.
- `requiredEntryFiles` and `entriesFromTiles` return log entries only after each has matched its leaf hash in the tree.
- The result codes that begin with `TLOG_TILES_` are new and come only from these functions.

## Draft 00 snapshot

- The edition label changes from `draft-43` to `draft-00` and the package version from `0.43.0-draft.43` to `0.0.0-draft.0`.
- Code, formats, result codes and vectors are those of `draft-43`; a consumer of that edition only has to accept the new label.
