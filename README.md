# rattle-jose

Workstream C of the rattle-http programme, in [Rattle](https://github.com/anthropics/rattle):
canonical base64url and base64, strict PEM, a bounded JSON subset, the members of a JSON object,
the AKP JWK thumbprint (RFC 9964 §6), and JWS verification and signing in rattle-http's JOSE
profile (PROFILE.md "JOSE profile"; INTERFACES.md "C's result"). SHA-256 comes from
rattle-sha2's local `sha256` branch (worktree `../rattle-sha2-sha256`, not merged, not pushed).

Local, unpublished, not pushed. MIT ([LICENSE](LICENSE)); see [NOTICE](NOTICE). The plan is
[docs/PLAN.md](docs/PLAN.md) (revision 2); reviews are in [docs/REVIEWS.md](docs/REVIEWS.md).

```rust
// jose_jws: the server's verification (INTERFACES.md "C's result")
pub fn verify_jws<K: KeyLookup>(log: &mut CryptoLog, body: &[u8], expected_url: &[u8], keys: &K)
    -> Result<JwsVerified, JwsError>              // JwsError = Refused(Refusal) | LogFull | BadSignature
pub fn protected_nonce(body: &[u8]) -> ProtectedNonce   // F's rows 4–5, the same first step
pub fn check(body: &[u8]) -> Result<Checked, Refusal>   // rows 4, 6, 7, 8
// jose_sign: the client's signing
pub fn sign_jws(log, k: &AccountKey, nonce, url, key: &SignKey, payload, rnd: Rnd32) -> Result<Vec<u8>, SignJwsError>
// jose_thumb: RFC 7638 / RFC 9964 §6 thumbprint, RFC 8555 §8.1 key authorization
pub fn thumbprint(pk: &Public65, out: &mut [u8; 32]);  pub fn key_authorization(token, pk) -> Vec<u8>
// codecs
jose_b64::{encode_url, decode_url, encode_std, decode_std}; jose_pem::{encode_cert, decode_chain};
jose_json::{parse, write_text, utf8_ok}; jose_obj::{object, lookup, lookup_text}
```

## Layout

| Path | Crate | What |
|---|---|---|
| `b64/` | `jose_b64` | RFC 4648 §4/§5 twin, exactness theorems, the four codecs (worker B) |
| `pem/` | `jose_pem` | strict-LF CERTIFICATE PEM (D-P1): twin, exactness, codecs (worker B) |
| `json/` | `jose_json` | the bounded RFC 8259 subset: twin parser to an event list, `parse`, `write_text`, round trip (worker J) |
| `obj/` | `jose_obj` | an object's members over the events, each value a string, an object of strings, or other (worker J) |
| `jws/` | `jose_jws` | the JWS twin in ACME.md's refusal order; `check`, `protected_nonce`, `verify_jws` (lead) |
| `sign/` | `jose_sign` | the client's `sign_jws` (worker J) |
| `thumb/` | `jose_thumb` | thumbprint and key authorization over SHA-256 (worker B) |
| `cli/` | `josecli` | the proved driver: one module per area |
| `tests/` | | Python tests of the driver; `mutations_*.py` hold the planted bugs as exact patches |
| `testdata/` | | RFC 9964 Appendix A.1 extracts (`SOURCES.md`) |
| `docs/` | | PLAN, SPEC-REVIEW, PORTING, PROOFS (every planted bug), REVIEWS, HANDOFF |

## Reproducing

**Checkouts.** Only a sibling checkout of [Rattle](https://github.com/anthropics/rattle) at
`3237c1496bb7566637d2bacf51c67d8c984d4e56` is needed next to this repository (`../rattle/rattle`);
every other dependency, rattle-sha2 and the rattle-http shared crate included, is fetched by Bazel
from its pinned GitHub commit. `tools/b` is the programme's build-host wrapper (it takes
rattle-http's `tools/slice-lock`); elsewhere run `bazel build //cli:josecli` directly. Paths under
`/home/ubuntu/code` in these documents refer to that build host and are not published.

```sh
sha256sum ../rattle/rattle/build/rattle      # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
tools/b build //cli:josecli                   # the verdict: slice-lock 8-15, proofs of every crate
for t in b64 pem json thumbprint rfc9964 sign protocol jws interop; do python3 -I tests/$t.py; done
python3 -I tests/jws.py 2                     # the second seed
```

`user.bazelrc` (untracked) holds CONVENTIONS.md's two lines. Dependencies: rattle-http/shared
(local, `fbe939b`), rattle-sha2 `sha256` worktree (local, `bdeba18`), rattle-mldsa `f36032f`,
rattle-sha3 `74185fa` (pinned).

## Claims

Statuses as in rattle-http CONVENTIONS.md. "Proved" means AnTT checks it in a crate that the
proved driver `cli/josecli` links. The JWS row says how O1, O2 and O3 are discharged.

| Claim | Status | Where |
|---|---|---|
| **`verify_jws`**: two-sided, for calls that return. With V = `jws.verdict body expected_url accounts expects`: a refusal before the signature is exactly V's first failing row (ACME.md rows 4, 6, 7, 8, 9, 10) with the log unchanged; `LogFull` if and only if V passed and the log was full (`full` and `capacity` clauses), log unchanged; otherwise (the log below `LOG_LIMIT`) it gains exactly one entry `(Verify, Jws, k, signing_input body, sig body, ok)` at index `length log.old.entries`, where k is the key V selected (the `jwk`'s, or `accounts kid`), and the result is `Ok j` when ok is true — with `decode body ≡ Some (j.header, j.payload)`, `j.header.url ≡ expected_url`, `j.entry` that index — and `BadSignature` when false. **O1: Proved** (the I1 wrapper builds M from the two received strings; the key is the header's). **O2 above the wrapper: Proved.** O2 inside: H-WRAP-VERIFY. O3: H-MLDSA-VERIFY. | Proved, given H-WRAP-VERIFY (and H-MLDSA-VERIFY for the meaning of `ok`) | `jws/src/lib.rt`, `jws/proofs/Lib.antt` |
| `check` computes the twin's R4–R8; `protected_nonce` the twin's nonce reading from the same R4 step | Proved | `jws/src/lib.rt` |
| Twin lemmas — nonce (C-R1 finding 3): `check b ≡ Ok c → protected_nonce b ≡ Nonce c.0.0`; `check b ≡ Err Unreadable ↔ protected_nonce b ≡ Unparseable` | Proved | `jws/lemmas/Nonce.antt` |
| Twin lemmas — success refinement of `JwsVerified` (C-R2 finding 5): an accepted verdict gives `check b ≡ Ok c` and `resolve … ≡ Ok k` (`verdict-parts`), `decode b ≡ Some (c.0, c.1)` and `Accepts b` (`check-accepts`), the received `alg` is the string ML-DSA-65 (`check-alg`), the key is the header's selection (`resolve-key`), the url is the expected one (`resolve-url`, `verdict-url`) | Proved | `jws/lemmas/Accepts.antt`, `Facts.antt`, `Refusals.antt` |
| Twin lemmas — the exit refusals in general: a header with both `jwk` and `kid` is never accepted (`jwk-and-kid`); a header member other than `alg`, `nonce`, `url`, `jwk`, `kid` (e.g. `b64`, `crit`) is never accepted (`extra-member`); for a body whose protected header is read (R4) and whose `alg` passes R6, a `jwk` that is an object of strings with `priv` or another extra member gives `BadPublicKey` (`jwk-priv`, `jwk-extra`; R6 wins when both defects are present); no distinctness hypothesis | Proved | `jws/lemmas/Refusals.antt` |
| JWS twin known answers (47, by `refl`) on the decision after decoding, including a positive AKP key and signature from RFC 9964's figures | Proved | `jws/lemmas/Kats.antt` |
| JWS twin known answers on whole bodies (17, by `refl`): `check`, `decode`, `signing_input`, `sig` and `protected_nonce` of a real driver-signed POST-as-GET body (parts taken apart by Python), and the R4/R6/R8 answers and nonce classification (`Unparseable`, `Missing`, `NotText`, `Nonce`) of short bodies | Proved | `jws/lemmas/DirectKats.antt` |
| The JWS twin says what PROFILE "JOSE profile", ACME.md rows 4–11 and RFC 7515/8555/9964 say, within the profile's closed member sets | Reviewed (the lead, `e78a4cd`; Astra's conformance review C-R2 at `6edd051`, docs/REVIEWS.md) | `docs/SPEC-REVIEW.md` "JWS" |
| `object`, `lookup`, `lookup_text` compute the members twin; 13 KATs | Proved | `obj/` |
| `parse` computes the bounded JSON twin (RFC 8259 subset: no numbers, depth ≤ 4, ≤ 16 members/items, ≤ 64 values, strings ≤ 16,384 bytes, UTF-8 per RFC 3629, surrogate pairs, duplicates refused after unescaping); `write_text` and `utf8_ok` compute theirs; round trip `parse (write_text s) ≡ Some [Text s]` for well-formed UTF-8 within the limit; 69 KATs | Proved | `json/` |
| `encode_url`, `decode_url`, `encode_std`, `decode_std` compute the RFC 4648 twin; exactness `decode s ≡ Some x ↔ encode x ≡ s` (both forms, bytes `x`); lengths; alphabet; 82 KATs | Proved | `b64/` |
| `encode_cert`, `decode_chain` compute the strict PEM twin; exactness `decode_chain t ≡ Some ds ↔ ds non-empty, each d non-empty, concat (map encode_cert ds) ≡ t`, for lists of byte strings `ds` (and a successful decoding gives byte strings, `decode_chain-bytes`); 28 KATs | Proved | `pem/` |
| `thumbprint` = SHA-256 of `{"alg":"ML-DSA-65","kty":"AKP","pub":"…"}`; `thumbprint_b64`, `key_authorization` compute the twin; 4 KATs | Proved (SHA-256 by rattle-sha2's proved contract) | `thumb/` |
| `sha256` computes the FIPS 180-4 / HACL* twin for every input up to 2^61 − 1 bytes; schedule = FIPS 180-4 §6.2.2; 9 KATs | Proved (rattle-sha2 `sha256` branch, its own claims table) | `../rattle-sha2-sha256` |
| `sign_jws`, for calls that return: refused ↔ not admissible (log unchanged); `LogFull` ↔ admissible and full (unchanged); a signing error appends the wrapper's failed entry; `Ok b` appends `(Sign, Jws, k, P ‖ "." ‖ Q, s, true)` and `b ≡ serialize P Q (encode_url s)`, with `length s ≡ 3309`, `small s ≡ true`, `Jws.signing_input b ≡ P ‖ "." ‖ Q` and `Jws.sig b ≡ s` (`fa628ed`); 11 KATs. **O1: Proved** (P, Q built from the inputs; the account key by type). **O2 above the wrapper: Proved** (the body carries the signature the entry records). Inside: H-WRAP-SIGN. That `s` is an ML-DSA-65 signature: H-MLDSA-SIGN. | Proved, given H-WRAP-SIGN | `sign/` |
| Round trip (the executable check, tests/interop.py (c), compares only the header values and payload that `jwsverify` returns for 30 real `jwssign` bodies, not the full `Checked` value): for admissible inputs (byte strings; nonce, url, kid well-formed UTF-8 ≤ 256 bytes; payload ≤ 12,288; header ≤ 4,096), a 1,952-byte key and any 3,309-byte `s`, `jws.check (serialize P Q (encode_url s)) ≡ Ok ((nonce, url, key), payload, P, Q, s)` for both key forms, hence `decode`, `signing_input` (= `sign_jws`'s Sign entry message) and `sig` of the client's body; also tested (tests/sign.py, interop.py) | Proved | `sign/lemmas/RoundTrip.antt` (`check-jwk`, `check-kid`, `read-back-*`) |
| The driver, linked with every crate, is a whole program whose MIR has no undefined behaviour for any input, and whose executable refines that MIR by Rattle's backend theorem, up to the aborts for lack of a resource that the theorem allows (a stack overflow at any call, a killed process); what it prints has no contract | Proved (the driver's verdict) | `cli/` |
| RFC 9964 A.1: the three `kid`s recomputed with hashlib from the exact bytes; the driver's ML-DSA-65 thumbprint equals its `kid`; the published ML-DSA-65 JWS verifies through the I1 wrapper on its exact components and is refused by `verify_jws` (no `nonce`/`url`) | Tested only | `tests/thumbprint.py`, `tests/rfc9964.py` |
| Conformance corpus: every refusal row and every adjacent pair, both sides of every bound, duplicates (literal and after unescaping), `jwk`+`kid`, `priv`/`b64`/`crit`, wrong `url`, non-canonical base64url, POST-as-GET versus `{}`, escaped characters, the re-serialization check, capacity | Tested only (905 cases per seed; 3,764 and 3,744 checks) | `tests/jws.py` |
| OpenSSL 3.5.5 ML-DSA-65 interop over the exact signing input, both directions | Tested only (75 signatures, 30 sign→verify round trips, 520 checks) | `tests/interop.py` |
| Codec and JSON differential tests against Python | Tested only | `tests/b64.py`, `pem.py`, `json.py`, `sign.py` |

Every planted bug, with what caught it, is in [docs/PROOFS.md](docs/PROOFS.md).

## Deviations and profile restrictions

- **D-P1** (PROFILE): PEM is received only in the strict LF form.
- **D-J1** (PROFILE, frozen by CR-7): closed JOSE member sets. The envelope, the protected header
  and the AKP `jwk` refuse any other member, where RFC 7515 §4 (unrecognised non-critical header
  parameters), §7.2.1–7.2.2 (other serialization members) and RFC 7517 §4 (unrecognised JWK
  members) require a recipient to ignore them.
- **The JSON subset** refuses numbers and anything beyond the limits; a body that it refuses is
  `Unreadable` (no nonce identified).
- **D-A3**: ML-DSA-65 only; no ES256.

## What is not claimed

- **ML-DSA itself**: H-MLDSA-* (rattle-mldsa's README); the wrappers are `#[partial]`, so
  `verify_jws` and `sign_jws` are claimed for calls that return.
- **The bridge**: that a recorded `ok` is the primitive's answer is H-WRAP-VERIFY / H-WRAP-SIGN
  (THEOREM.md), reviewed and tested, not proved.
- **F's side of I-7**: that the log is the operation's own, that `KeyLookup` reflects the current
  accounts and route, that `expected_url` is the dispatched resource's advertised URL, and that F
  invalidates `protected_nonce`'s nonce (PLAN §5′, `docs/HANDOFF.md`).
- **Key provenance**: a 1,952-byte `pub` is a valid ML-DSA-65 encoding; nothing here says who holds
  its seed.
- **Constant time, erasure of secrets, general JOSE or JSON conformance** beyond the profile.
- **Streaming SHA-256, HMAC-SHA-256, SHA-224**: not ported.
