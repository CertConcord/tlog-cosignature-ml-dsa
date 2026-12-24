# Changes

What each public snapshot changes for a consumer, newest first.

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
