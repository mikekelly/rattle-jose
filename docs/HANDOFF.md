# Handoff (workstream C)

**Last result (21 Dec 2026), at the published pins.** rattle-jose `218adf9` (the driver's `obj`
and `jwscheck`, and `Checked`'s accessors; the commits after it change only documents), built
with the pins of `MODULE.bazel`: rattle-sha2 `917a2f2`, rattle-http/shared `bfbd2d4`,
rattle-mldsa `f36032f`, rattle-sha3 `74185fa`. `bazel build //...` exits 0; josecli SHA-256
`c9e9eea5cdf914c2585e9475aafa1306474adb3254e626e4418731e624c19f60`. Tests, all 0 failures: b64
67,316 checks; pem 1,485; json PASS (4,000 documents per seed, 1,814 write_text); thumbprint
90; rfc9964 12; sign 347 requests; protocol 161 malformed + 5 non-UTF-8 + 24 groups; jws 905
cases (seed 1 3,764 checks, seed 2 3,744); interop 75 signatures, 30 round trips, 581 checks
(the whole `Checked` value included); obj 24 written cases, 588 and 532 document event lists
and 4,000 random ones for seeds 1 and 2.

**Earlier results (historical, at pre-publication pins).** 20 Dec 2026, 21:10 UTC: rattle-jose
`fa628ed` (sign_jws's read-back clause for F; josecli
`b695545c04398e106c7ddc6abac056a30a5f4b52f603a799c60d4c5a474bcd93`; sign.py, jws.py seeds 1–2
and interop.py rerun, 0 failures), against rattle-sha2's `sha256` branch and rattle-http/shared
`fbe939b`, both then local; the same driver at the GitHub pins (`eef5c6a`). Before that:
rattle-jose `ff76859` (driver unchanged since `3dd7bf5`), rattle-sha2 `sha256` `cd39a31` (code as
at `bdeba18`), rattle-http/shared `fbe939b`; josecli SHA-256
`abaf3354dfdf47d37b1a55389eb65e686043117899c0479b22740a1542c90fd4`; the suites as above with
protocol 146 + 5 + 21 and interop 520 checks. C-CR1–C-CR4 approved as CR-7 (rattle-http
`757b1c9`). C-R3 (the orchestrator's narrow re-review): "Conforms with changes"; its changes are
made (docs/REVIEWS.md "C-R3").

**State (20 Dec 2026).** Every C crate builds with its proofs and is linked by the proved driver
`cli/josecli`; all tests pass ([CLAIMS.md](CLAIMS.md)). The phase-1 exit criteria are recorded in
docs/CLAIMS.md and docs/PROOFS.md; the conformance review is C-R2 (docs/REVIEWS.md).

## Reproduce the last result

```sh
sha256sum ../rattle/rattle/build/rattle        # f33002fb…47e0
tools/b build //cli:josecli                     # the verdict (or: bazel build //cli:josecli)
for t in b64 pem json thumbprint rfc9964 sign protocol jws interop obj; do python3 -I tests/$t.py; done
python3 -I tests/jws.py 2; python3 -I tests/obj.py 2
cd ../rattle-sha2 && tools/b build //... &&        # a checkout of rattle-sha2 (SHA-256 is on its main since 917a2f2)
 for t in cavp acvp differential protocol; do python3 -I tests/$t.py bazel-bin/cli/sha2cli; done
```

## For F (rattle-cat): how to consume C

- `jose_jws::verify_jws(log, body, expected_url, &lookup)`; map `JwsError` as in PLAN §5′
  (`Refused(Unreadable|Malformed|WrongKeyForm)` → `400 malformed`; `LogFull` → `500
  serverInternal`, C-CR1).
- Call `jose_jws::protected_nonce(body)` at row 4–5 and invalidate its nonce before
  `verify_jws`; `Unparseable` exactly when `verify_jws` would answer `Refused(Unreadable)`.
- Implement `KeyLookup` per route: `expects_jwk` true exactly on newAccount; `account_key(kid)`
  the key of the account whose URL is exactly `kid`. **F's obligations for I-7:** the log is the
  operation's own (id recorded at opening); `accounts`/`expects` are the current account map and
  the route; `expected_url` is the advertised URL of the dispatched resource; the payload decoded
  is `JwsVerified::payload`.
- Thumbprints and key authorizations: `jose_thumb`. Fingerprints: `sha2::sha256` from
  rattle-sha2 at `917a2f2`, the pin of `MODULE.bazel` (`requires length ≤ 2^61 − 1`). PEM: `jose_pem::decode_chain`, then F checks
  exactly two certificates (leaf, intermediate) and the 22,528-byte limit.
- Client: `jose_sign::sign_jws` (newAccount with `SignKey::Jwk`, others `SignKey::Kid(url)`).

## First open obligation

None open in C's scope. H-WRAP-VERIFY and H-WRAP-SIGN have their independent review: rattle-http's
F-R1 (Astra, at rattle-http `edd4e79`, shared code `406fc52`) found every wrapper's primitive
call to hold, and the verify and sign wrappers are unchanged at the pinned `bfbd2d4`
([CLAIMS.md](CLAIMS.md#what-is-not-claimed)). No review covers the later KeyGen refactor
(`e8a4c65`), which moved H-WRAP-KEYGEN's calls into `generate_*_from`; no claim here rests on it.
The next smallest useful claims: a review verdict on that refactor (the shared crate's), F's side
of I-7 (above), and a way for a proved program to read a log entry's purpose (see "Planted
bugs").

## Change requests

C-CR1–C-CR4 were approved as built by CR-7 (rattle-http `757b1c9`): `JwsError::LogFull` → `500`
in INTERFACES "C's result", ACME.md rows 4 and 10, and deviation D-J1 in PROFILE. None is open.

## Output bases

None is live: the orchestrator expunged rattle-jose's and the `sha256` worktree's after verifying,
and every disposable copy used for planted bugs was expunged and removed when its campaign ended.

## Planted bugs

Every mutation script (`tests/mutations_*.py`, and rattle-sha2's `tests/mutations.py`, called
`mutations256.py` at the pinned `917a2f2`) writes only to a disposable copy named on its command
line and refuses the shared checkout. `tests/replant.py` (likewise rattle-sha2's) re-measures a
list of bugs in such a copy; the final re-measurement of 20 December, and that of 21 December
for the plants the new tests reach, are in docs/PROOFS.md. M8d (an entry for a different purpose)
is still seen by the proof alone: at the pinned shared crate a `CryptoLog` exposes only `id()`
and `len()`, so no program outside that crate, the driver included, can read an entry's purpose.
Making it visible needs a public accessor in rattle-http's `shared/` (for example
`CryptoLog::purpose(i) -> Option<Purpose>`, with a contract over `entries`) and a new pin.
