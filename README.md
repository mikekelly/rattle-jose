# rattle-jose

JOSE for ACME, with machine-checked proofs: JWS verification and signing with ML-DSA-65
(RFC 7515 flattened JSON serialization, RFC 8555 §6.2, RFC 9964), computed over the original
encoded bytes and refusing in ACME's fixed order; the AKP JWK thumbprint (RFC 7638, RFC 9964 §6)
and key authorization (RFC 8555 §8.1); a bounded JSON subset (RFC 8259); canonical base64url and
base64 (RFC 4648); and strict PEM (RFC 7468).

It is written in [Rattle](https://github.com/anthropics/rattle), a Rust dialect whose programs
carry machine-checked proofs, checked by its proof assistant AnTT. The specifications ("twins")
were written from the RFCs and the code from the twins; no donor code is ported
([docs/PORTING.md](docs/PORTING.md)). SHA-256 comes from
[rattle-sha2](https://github.com/mikekelly/rattle-sha2). This is workstream C of the
[rattle-http](https://github.com/mikekelly/rattle-http) programme, whose JOSE profile it
implements.

**Status.** Research code, not audited. Constant time and erasure of secrets are not claimed.
Read [the claims](docs/CLAIMS.md) before relying on it.

## At a glance

Status words are those of the [claims table](docs/CLAIMS.md#the-claims-table).

- **Proved, given H-WRAP-VERIFY** (and H-MLDSA-VERIFY for the meaning of `ok`): `verify_jws`,
  two-sided, for calls that return. A refusal before the signature is exactly the twin's first
  failing row with the log unchanged; otherwise the log gains exactly one verification entry
  over the body's own signing input and signature, under the key the header selects.
- **Proved, given H-WRAP-SIGN**: `sign_jws`, for calls that return; that its output is an
  ML-DSA-65 signature is H-MLDSA-SIGN. **Proved**: the body it writes reads back through the
  verifier's `check` as the same header, payload, signing input and signature.
- **Proved**: the codecs compute their twins, with exactness theorems for base64
  (`decode s ≡ Some x ↔ encode x ≡ s`) and PEM; `parse` computes the bounded JSON twin, with a
  `write_text` round trip; `thumbprint` and `key_authorization` compute theirs (SHA-256 by
  rattle-sha2's proved contract); twin lemmas on refusals and the nonce; known answers by `refl`.
- **Proved** (the driver's verdict): the test driver, linked with every crate, is a whole program
  whose MIR has no undefined behaviour for any input, and whose executable refines that MIR by
  Rattle's backend theorem, up to the aborts for lack of a resource that the theorem allows.
- **Reviewed**: that the JWS twin says what the profile and RFC 7515/8555/9964 say, within the
  profile's closed member sets ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)).
- **Tested only**: the RFC 9964 Appendix A.1 vectors; a conformance corpus of 905 cases per seed;
  OpenSSL 3.5.5 ML-DSA-65 interop over the exact signing input, in both directions, with the
  whole `check` value of each signed body; differential tests of the codecs and JSON against
  Python, and of `jose_obj::object` on any event list against its twin.
- **Deviations**: ML-DSA-65 only (D-A3); closed JOSE member sets where the RFCs require ignoring
  unknown members (D-J1); strict-LF PEM (D-P1); no JSON numbers
  ([all of them](docs/CLAIMS.md#deviations-and-profile-restrictions)).

Every planted bug, with what caught it, is in [docs/PROOFS.md](docs/PROOFS.md).

## Quick start

You need Bazel (the version in `.bazelversion`), x86-64 Linux, Python 3, OpenSSL 3.5.5 (with
ML-DSA) for the tests, and a sibling checkout of [Rattle](https://github.com/anthropics/rattle) at
commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` with its compiler built, so that
`../rattle/rattle` resolves from this repository. Bazel fetches every other dependency from its pinned GitHub commit.

```sh
sha256sum ../rattle/rattle/build/rattle      # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
bazel build //cli:josecli                     # the verdict: the proofs of every crate
for t in b64 pem json thumbprint rfc9964 sign protocol jws interop obj; do python3 -I tests/$t.py; done
python3 -I tests/jws.py 2; python3 -I tests/obj.py 2   # the second seeds
```

The build exits 0 once every proof is checked. Each test exits 0 and ends by reporting no
failure (`0 failure(s)`, `0 failures` or `PASS`). The recorded counts, the dependency pins and
the optional `tools/b` helper are in [docs/REPRODUCING.md](docs/REPRODUCING.md).

## Using it

```rust
// jose_jws: the server's verification (INTERFACES.md "C's result")
pub fn verify_jws<K: KeyLookup>(log: &mut CryptoLog, body: &[u8], expected_url: &[u8], keys: &K)
    -> Result<JwsVerified, JwsError>              // JwsError = Refused(Refusal) | LogFull | BadSignature
pub fn protected_nonce(body: &[u8]) -> ProtectedNonce   // F's rows 4–5, the same first step
pub fn check(body: &[u8]) -> Result<Checked, Refusal>   // rows 4, 6, 7, 8
// Checked::{header, payload, protected, payload_text, signature}: its five parts
// jose_sign: the client's signing
pub fn sign_jws(log, k: &AccountKey, nonce, url, key: &SignKey, payload, rnd: Rnd32) -> Result<Vec<u8>, SignJwsError>
// jose_thumb: RFC 7638 / RFC 9964 §6 thumbprint, RFC 8555 §8.1 key authorization
pub fn thumbprint(pk: &Public65, out: &mut [u8; 32]);  pub fn key_authorization(token, pk) -> Vec<u8>
// codecs
jose_b64::{encode_url, decode_url, encode_std, decode_std}; jose_pem::{encode_cert, decode_chain};
jose_json::{parse, write_text, utf8_ok}; jose_obj::{object, lookup, lookup_text}
```

`CryptoLog`, the role-typed keys and the signing and verification wrappers come from rattle-http's
shared crate. How a server consumes `verify_jws` and `protected_nonce`, and what it must supply,
is in [docs/HANDOFF.md](docs/HANDOFF.md#for-f-rattle-cat-how-to-consume-c). `cli/josecli` is the
test driver: one request per line on standard input, one answer per line.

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
| `docs/` | | the documents below |

## Documentation

| Document | What it holds |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | the full claims table, [deviations](docs/CLAIMS.md#deviations-and-profile-restrictions) and [what is not claimed](docs/CLAIMS.md#what-is-not-claimed) |
| [docs/PROOFS.md](docs/PROOFS.md) | each crate's theorems, how the proofs go, and every planted bug with what caught it ([re-measurement](docs/PROOFS.md#re-measurement-in-a-disposable-copy-final-review-finding-3)) |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | checkouts, pins, commands, expected results |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | the twins against the RFCs and the profile, clause by clause |
| [docs/PORTING.md](docs/PORTING.md), [SOURCES.md](SOURCES.md) | where the code came from |
| [docs/REVIEWS.md](docs/REVIEWS.md) | the independent reviews (Astra 6.3), their verdicts and dispositions |
| [docs/HANDOFF.md](docs/HANDOFF.md) | the last recorded result, how rattle-cat consumes this library, open obligations |
| [docs/PLAN.md](docs/PLAN.md) | the plan (revision 2) |
| [testdata/SOURCES.md](testdata/SOURCES.md) | the RFC 9964 test data and their licence |

PROFILE.md, ACME.md, INTERFACES.md, THEOREM.md and CONVENTIONS.md, cited throughout, are
[rattle-http's documents](https://github.com/mikekelly/rattle-http/tree/main/docs).

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of the Rattle
  cryptography repositories.
- [rattle-http](https://github.com/mikekelly/rattle-http): the programme's hub, with the profile,
  the interfaces, the theorem and the shared crate that this library builds on.
- [rattle-sha2](https://github.com/mikekelly/rattle-sha2) (SHA-256),
  [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa) (ML-DSA-65) and
  [rattle-sha3](https://github.com/mikekelly/rattle-sha3): dependencies.
- [rattle-cat](https://github.com/mikekelly/rattle-cat): the ACME server and client that consume
  this library; [rattle-pki](https://github.com/mikekelly/rattle-pki),
  [rattle-tls](https://github.com/mikekelly/rattle-tls) and
  [rattle-http1](https://github.com/mikekelly/rattle-http1) are the programme's other libraries.

## License

MIT ([LICENSE](LICENSE)). [NOTICE](NOTICE) lists the material taken from Rattle (Apache 2.0,
under `third_party/rattle/`) and the RFC 9964 code components (Revised BSD,
[testdata/rfc9964/LICENSE.md](testdata/rfc9964/LICENSE.md)).
