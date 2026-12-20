# Handoff (workstream C)

**State (20 Dec 2026).** Every C crate builds with its proofs and is linked by the proved driver
`cli/josecli`; all tests pass (README "Claims"). The phase-1 exit criteria are recorded in
README and docs/PROOFS.md; the conformance review is C-R2 (docs/REVIEWS.md).

## Reproduce the last result

```sh
cd ~/code/rattle-jose
sha256sum ../rattle/rattle/build/rattle        # f33002fb…47e0
tools/b build //cli:josecli                     # slice-lock 8-15; the verdict
for t in b64 pem json thumbprint rfc9964 sign jws interop; do python3 -I tests/$t.py; done
cd ../rattle-sha2-sha256 && tools/b build //... && for t in cavp acvp differential protocol; do python3 -I tests/$t.py bazel-bin/cli/sha2cli; done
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
- Thumbprints and key authorizations: `jose_thumb`. Fingerprints: `sha2::sha256` from the
  `sha256` worktree (`requires length ≤ 2^61 − 1`). PEM: `jose_pem::decode_chain`, then F checks
  exactly two certificates (leaf, intermediate) and the 22,528-byte limit.
- Client: `jose_sign::sign_jws` (newAccount with `SignKey::Jwk`, others `SignKey::Kid(url)`).

## First open obligation

- The round trip `jws.check (sign_jws's body) ≡ Ok (…)`: worker J's `sign/lemmas/RoundTrip.antt`
  (part 1 proved: the JSON twin reads the envelope and both header forms back as their events);
  the rest is the next smallest useful claim.

## Change requests

C-CR1, C-CR2, C-CR3 and the C-note (rattle-http WORKSTREAMS.md, 20 Dec 19:50 UTC). Not applied
to frozen documents; C implements C-CR1 and C-CR2 as proposed.

## Output bases

`~/.cache/bazel/_bazel_ubuntu/27dc6063…` (rattle-jose) and the `rattle-sha2-sha256` worktree's.
Expunge with `tools/b clean --expunge` in each when the work is merged or abandoned.
