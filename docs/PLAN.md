# rattle-jose plan (workstream C: JOSE and codecs)

*A historical record. The claims table it places in the README is now in [CLAIMS.md](CLAIMS.md),
and rattle-sha2's `sha256` branch and worktree, described here as unmerged and unpushed, has
since landed on rattle-sha2's `main` (`917a2f2`). The plan to port Verilith's base64
`scalar.rs` and keep ported files in `third_party/verilith/` was not carried out: nothing was
ported ([PORTING.md](PORTING.md)), that directory was never created, and SOURCES.md has no
rows. The rows below that say otherwise are marked.*

Revision 2, 20 December 2026, 19:45 UTC (revision 1: 17:55 UTC, reviewed by Astra as C-R1,
`docs/REVIEWS.md`). Author: the C lead. Time box: 21 Dec 00:30 UTC.

## Revision 2: what changed after Astra's plan review (C-R1)

Revision 2 records the design as built; where it differs from revision 1 below, **this section
and §3.4′, §4′, §5′ govern**. Finding numbers are C-R1's.

1. **R6 is the literal frozen row (finding 1).** `alg` must be exactly the string `ML-DSA-65`;
   absent, `null`, any non-string or another string is `BadSignatureAlgorithm`, and wins over a
   bad `jwk`.
2. **The key-form rule moves after the url (finding 2).** R10a `WrongKeyForm` (F: `400
   malformed`) comes after R9 `WrongUrl` and before account lookup, as INTERFACES' F section
   places key resolution. C-CR2 now asks only that ACME.md row 10 name it.
3. **One R4 step for check and nonce (finding 3).** `read_protected` is one twin function;
   `check` and `protected_nonce` are both defined through it, and the twin lemmas (`jws/lemmas/
   Nonce.antt`) prove `check b ≡ Ok c → protected_nonce b ≡ Nonce (c's nonce)` and
   `check b ≡ Err Unreadable ↔ protected_nonce b ≡ Unparseable`. The R4 refusal has its own
   name, `Unreadable`, distinct from R8's `Malformed`. Outer-envelope defects that the JSON
   subset refuses (a duplicate member anywhere, a number, invalid UTF-8) make the body
   `Unreadable`, so no nonce is identified: recorded as a C-note for F.
4. **Sizes in the twin (finding 4).** The body bound (32,768) is R4; `url` longer than 256 bytes
   is R8 `Malformed` (PROFILE's URL row), before the url comparison. F validates the nonce's
   form (22 base64url characters of 16 bytes) at row 5; C only requires it to be a string.
5. **The contract (finding 5).** Stated by matching the pre-signature verdict, capacity and
   result; scoped quantifiers; `decode` as `Some (…)`; exact incoming-body equality in the
   postcondition (not in `JwsVerified`, which carries no body); **for calls that return**
   (the I1 wrapper is `#[partial]`). `JwsError` is `Refused(Refusal) | LogFull | BadSignature`.
6. **F-side obligations (finding 6)** are listed in §5′ and in the handoff.
7. **M1 split (finding 7).** (a) the RFC 9964 A.1 ML-DSA-65 JWS verifies through the I1 wrapper
   on its exact components; (b) `jwsverify` refuses it (`malformed`: no nonce or url); (c)
   profile-conforming JWSs, including other member orders, verify (tests/jws.py).
8. **Thumbprint vectors (finding 8).** All three A.1 kids by hashlib; the driver for ML-DSA-65.
   The zero-seed key generation check is dropped (I1's entropy stays encapsulated).
9. **Signing input wording (finding 9).** The ASCII bytes of the extracted `protected` and
   `payload` string values, one `.` between. Outer `\uXXXX` escapes are tested.
10. **Closed member sets (finding 10)** are documented in SPEC-REVIEW as profile restrictions;
    a ruling on deviation identifiers is requested (C-CR3).
11. **JSON definitions (finding 11)** as built by J: scalar depth 0, a container 1 + its deepest
    child (an empty container 1); each value counted once (containers included, names and
    closes not); per document; recursion by depth with per-character fuel proved adequate.
12. **Codecs (finding 12):** B's exactness theorems carry the byte hypothesis; PEM decodes any
    non-empty chain, and the two-certificate check is F's (handoff).
13. **SHA-256 (finding 13):** as built by S, usize lengths, `requires length ≤ 2^61 − 1`,
    discharged in `jose_thumb` (the input is always 2,643 bytes) and the driver.
14. **Signing (finding 14):** `jose_sign` (worker J) is parameterised by the key's public bytes
    and states refused, full-log, primitive-error and success equations separately.
15. **Boundaries, precedence, plants (finding 15)** in tests/jws.py (S) and tests/mutations_jws.py
    (B). The cross-operation log variant is F's obligation (verify_jws has no `LogIds`).
16. **C-CR1 (finding 16):** `LogFull` after the verdict, before the signature, log unchanged.
17. **Order of work (finding 18):** a new crate `jose_obj` (object members over events, worker J)
    took the event walking off `jose_jws`; `jose_jws` does not depend on SHA-256, PEM or signing.
Frozen inputs: rattle-http `docs/` at 6b82fbb (PROFILE revision 5, INTERFACES revision 3 with
CR-1, ACME.md, THEOREM.md, CONVENTIONS.md, MANIFEST.md); the shared crate at e8a359b (I1 gate
passed, WORKSTREAMS.md F-I1-GATE).

## 0. What C delivers, and why

The ACME account is authenticated only if the server verifies the **original** encoded
`protected` and `payload` strings, at the **exact** advertised URL, with the key that the
header selects, and if the decision consumes the primitive's verdict through the I1 log
(INTERFACES.md I1, "C's result"; THEOREM.md I-7, which C owns with F). C provides:

| Deliverable | Repository | Consumers |
|---|---|---|
| One-shot SHA-256, proved against a FIPS 180-4 twin, 2^61 − 1-byte bound | rattle-sha2, branch `sha256`, worktree `../rattle-sha2-sha256` (never merged to `main`, never pushed — *at the time: it is on `main` since `917a2f2`*) | C (thumbprint), F (fingerprints, H-SHA256) |
| base64url (unpadded, canonical) and standard base64 (padded, canonical) | rattle-jose `b64/` (`jose_b64`) | C, F (nonces, tokens, key authorization) |
| Strict-LF PEM for `CERTIFICATE` (D-P1) | rattle-jose `pem/` (`jose_pem`) | F (chain download, client) |
| The bounded JSON subset | rattle-jose `json/` (`jose_json`) | C, F (typed payload decode) |
| AKP JWK, RFC 9964 §6 thumbprint, key authorization; `specs.jws.*`; `verify_jws`, `protected_nonce`, `sign_jws` | rattle-jose `jws/` (`jose_jws`) | F (`authenticate`, enroll client), A (refines its abstract `JwsVerified`) |
| The proved driver `cli/josecli` | rattle-jose `cli/` | tests |

JOSE stays pure: no nonce store, no account table. Account lookup is only through the
`KeyLookup` parameter (§5.3).

## 1. Layout and crates

House style (CONVENTIONS.md "Layout"). Crate names carry the `jose_` prefix; `sha2` and
`fips180` are rattle-sha2's existing crates.

| Path | Crate | Holds |
|---|---|---|
| `b64/` | `jose_b64` | twin `specs/Rfc4648.antt` (encode both forms; canonical decode; exactness theorems), `src/lib.rt` (encode/decode, scalar, ported from Verilith `text` base64 `scalar.rs` — *not done: written from the twin instead, PORTING.md*), proofs |
| `pem/` | `jose_pem` | twin `specs/Rfc7468.antt` (the strict form of PROFILE "PEM"), `src/lib.rt`, proofs; depends on `jose_b64` |
| `json/` | `jose_json` | twin `specs/Rfc8259.antt` (the bounded subset as a total parser to an event list), `src/lib.rt` (parser, string writer), proofs, `specs/Kats.antt` |
| `jws/` | `jose_jws` | twin `specs/Jws.antt` (`decode`, `Accepts`, `check`, `signing_input`, `sig`, `thumbprint_input`, the refusal order), `src/{lib,jwk,verify,sign}.rt`, proofs; depends on the three crates above, `rattle_http_shared` and rattle-sha2's `sha2` |
| `cli/` | binary `josecli` | the proved driver; one module per area (`cli/src/{b64,pem,json,jws}.rt`), one dispatch in `main.rt` |
| `tests/*.py` | | run `bazel-bin/cli/josecli` under `python3 -I` |
| `testdata/` | | RFC 9964 Appendix A.1 examples, extracted; OpenSSL interop fixtures; `SOURCES.md` |
| `third_party/verilith/` | | the ported Verilith files, unchanged, for side-by-side reading — *not created: nothing was ported (PORTING.md)* |

In rattle-sha2's worktree: `fips180/specs/Sha256.antt` (32-bit twin), `sha2/src/hacl256.rt`
(port), `sha2/proofs/*256*.antt`, `pub fn sha256` in `sha2/src/lib.rt`, driver commands,
`tests/` extended, docs (PORTING, SPEC-REVIEW, PROOFS) and the README claims table extended.

## 2. The JOSE profile as built (PROFILE.md "JOSE profile", unchanged)

- Flattened JSON serialization: exactly `protected`, `payload`, `signature`, each a JSON string.
- Protected header: exactly `alg`, `nonce`, `url` and one of `jwk` or `kid`; `alg` is
  `"ML-DSA-65"`; any other member (`b64`, `crit`, `typ`, …) is refused.
- `jwk`: exactly `kty:"AKP"`, `alg:"ML-DSA-65"`, `pub` (canonical base64url of exactly 1,952
  bytes, 2,603 characters). `priv`, `kid`, `use` or any other member is refused. Every 1,952-byte
  string is a valid FIPS 204 pkDecode input (ρ and 256·6 ten-bit t1 coefficients), so the length
  is the whole validity check (RFC 9964 §7.3).
- Signing input: the received `protected` string ‖ `.` ‖ the received `payload` string — the
  JSON string **values** (after JSON unescaping, which cannot change a base64url character). It
  is never rebuilt from decoded bytes or re-serialized JSON.
- Signature: canonical base64url of exactly 3,309 bytes (4,412 characters).
- base64url: RFC 4648 §5, unpadded, canonical: every character in the alphabet (no `=`, no
  whitespace, no `+`/`/`), length ≢ 1 (mod 4), trailing bits zero. Exactness theorem:
  `decode s ≡ Some x ↔ encode x ≡ s`.
- JSON: RFC 8259 subset (§4).
- Size limits (PROFILE "Size limits", C rows): decoded protected ≤ 4,096 bytes; payload
  base64url ≤ 16,384 characters (decoded ≤ 12,288); signature exactly 4,412 characters; JSON
  depth ≤ 4, ≤ 16 members per object, ≤ 16 items per array, ≤ 64 values in total, strings ≤
  16,384 bytes after unescaping. The 32,768-byte body limit is F's check (`413`) and is also
  enforced by `verify_jws` (refused as `Malformed`, never accepted).

## 3. The twins (written before porting; reviewed in `docs/SPEC-REVIEW.md`)

Each twin is total AnTT, readable without the code, written from the RFC, with known answers
proved by kernel evaluation (`refl`).

### 3.1 base64 (`jose_b64/specs/Rfc4648.antt`)

- `encode_url : List ℕ → List ℕ` (RFC 4648 §5 alphabet, no padding, §3.2) and `encode_std :
  List ℕ → List ℕ` (§4 alphabet, padded to a multiple of 4).
- `decode_url`, `decode_std : List ℕ → Option (List ℕ)`: structural, the way the code reads.
- **Exactness** (the canonicity theorems): `(s x : List ℕ) → (decode_url s ≡ Some x) ↔
  (encode_url x ≡ s)`, the same for `_std`, with `encode_*` producing only alphabet characters
  of the stated length. Bytes are numbers below 256 (a hypothesis on `x`).
- KATs: RFC 4648 §10's seven vectors in both forms; refusals of `=`, a space, `+` in url form,
  `-` in std form, length ≡ 1 mod 4, non-zero trailing bits (`QR` vs `QQ`), padding errors.

### 3.2 PEM (`jose_pem/specs/Rfc7468.antt`)

- `encode_cert der = "-----BEGIN CERTIFICATE-----\n" ++ lines (encode_std der) ++
  "-----END CERTIFICATE-----\n"`, where `lines` cuts into 64-character lines, each followed by
  LF, the last 1–64 characters. Defined for non-empty `der`.
- `decode_chain : List ℕ → Option (List (List ℕ))`.
- **Exactness**: `decode_chain t ≡ Some ds ↔ (ds ≢ []) × (every d in ds non-empty) ×
  (concat (map encode_cert ds) ≡ t)`. CRLF, blank lines, text outside the boundaries, other
  labels, headers and a missing final LF are therefore refused (D-P1).
- KATs: a 1-byte, 48-byte (one full line) and 49-byte DER; two adjacent messages; CRLF refused.

### 3.3 The bounded JSON subset (`jose_json/specs/Rfc8259.antt`)

- Output model: the **event list** of a value in document order, the Rattle enum
  `Event { BeginObj, BeginArr, Close, Name(Vec<u8>), Text(Vec<u8>), True, False, Null }`,
  which the twin sees as `types.Event` (strings and names are the UTF-8 bytes after unescaping).
- `parse : List ℕ → Option (List Event)`, a recursive-descent parser with explicit fuel (the
  input length), accepting exactly:
  - `ws value ws` and nothing else (complete consumption; RFC 8259 §2 whitespace is SP, HT,
    LF, CR); no BOM (a BOM is not `ws`);
  - values: object, array, string, `true`, `false`, `null`. **No numbers** (`-`, digits refused);
  - strings (§7): `"` … `"`, with `\" \\ \/ \b \f \n \r \t \uXXXX` (hex either case); a `\u`
    high surrogate must be followed by `\u` low surrogate (combined to one scalar); lone
    surrogates refused; unescaped bytes < 0x20 refused; raw bytes must be well-formed UTF-8
    (RFC 3629: no overlongs, no surrogates, ≤ U+10FFFF);
  - limits: nesting depth ≤ 4 (a scalar has depth 0, a container 1 + the deepest child);
    ≤ 16 members per object; ≤ 16 items per array; ≤ 64 values in total (member names are not
    values); every string and name ≤ 16,384 bytes after unescaping;
  - duplicate member names in one object refused, compared after unescaping.
- KATs (`json/specs/Kats.antt`, by `refl`): the envelope and header shapes, `{}`, nested
  depth 4 accepted and 5 refused, 16 and 17 members, a duplicate after unescaping
  (`{"a":"","a":""}`), a number, a BOM, trailing garbage, a lone surrogate, an overlong
  UTF-8 sequence, a control character.
- Also: `write_text s` (JSON string serialization with minimal escaping) with
  `parse (write_text s) ≡ Some [Text s]` for well-formed UTF-8 `s` within the limit (proved if
  time allows; otherwise tested only).

### 3.4 JWS, JWK and the thumbprint (`jose_jws/specs/Jws.antt`)

Written over the event lists and the base64 twin, so that it reads as the profile does.

- `Envelope`: from `parse body`, the events must be exactly
  `[BeginObj, Name n1, Text v1, Name n2, Text v2, Name n3, Text v3, Close]` with
  `{n1, n2, n3} = {protected, payload, signature}` (names distinct by the parser); gives the
  three **string values**.
- `Header`: `record { nonce : List ℕ; url : List ℕ; key : KeyRef }` with
  `data KeyRef = jwk (List ℕ) | kid (List ℕ)`, the AKP `pub` bytes or the `kid` string. `alg`
  is not stored: it is always `"ML-DSA-65"` when a header exists.
- `check body : Result (Header × List ℕ) Refusal` — the decision before key resolution, in
  ACME.md's order (rows 4, 6, 7, 8):
  1. **R4 `Malformed`** unless: `body` parses; it is an object with a `protected` string,
     canonical base64url, at most 5,462 characters; it decodes to bytes that parse as an
     object. (F's row 4; `protected_nonce` exposes exactly this step.)
  2. **R6 `BadSignatureAlgorithm`** if the header has an `alg` that is a string other than
     `ML-DSA-65`.
  3. **R7 `BadPublicKey`** if the header has a `jwk` that is not exactly the AKP public key
     above (not an object, a member missing or extra, `priv`, another `kty` or `alg`, `pub` not
     canonical base64url of 1,952 bytes).
  4. **R8 `Malformed`** unless: the envelope is exactly the three strings; the header's members
     are exactly `alg`, `nonce`, `url` and one of `jwk`/`kid`, with `alg`, `nonce`, `url`, `kid`
     strings (so `alg` absent is `Malformed`, and both or neither of `jwk`/`kid` is
     `Malformed`); `payload` is canonical base64url of at most 16,384 characters; `signature`
     is canonical base64url of exactly 3,309 bytes.
- `decode body : Option (Header × List ℕ)` is `check`'s `Ok` (header, decoded payload bytes).
  `Accepts body := (decode body ≢ None)`. `signing_input body` = protected value ‖ `46` ‖
  payload value; `sig body` = the decoded signature; both from the envelope.
- `verdict body url accounts expects_jwk : Result (Header × List ℕ × List ℕ) Refusal` (the
  pre-signature verdict, with the key): `check`, then **R8′ `Malformed`** if the key form is
  not the route's (`jwk` on a route that expects `kid` or the reverse, RFC 8555 §6.2), then
  **R9 `WrongUrl`** unless `header.url ≡ url`, then **R10 `AccountDoesNotExist`** if `kid k`
  and `accounts k ≡ None`; the key is the `jwk`'s bytes or `accounts k`.
- `thumbprint_input pub = "{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\"" ++ encode_url pub
  ++ "\"}"` (RFC 7638 §3.2–3.3 with RFC 9964 §6's members, no whitespace).
- KATs by `refl`: `check` on a minimal envelope shape with small stand-in components (the
  length checks make real ones too large for kernel evaluation; the full-size cases are tested),
  each refusal row, and `thumbprint_input` of a short `pub` (shape only).

### 3.5 SHA-256 (rattle-sha2 `sha256` worktree, `fips180/specs/Sha256.antt`)

Same method as the published SHA-384/512: transliterate HACL*'s F* `Spec.SHA2` for `SHA2_256`
(32-bit words, 64 rounds, `k224_256`, `h256`, 8-byte length, `max_input_length = 2^61 − 1`),
with `Spec.Hash.MD` padding and `Spec.Agile.Hash`; prove its schedule is FIPS 180-4's (as
`fips180/lemmas/Schedule.antt` does); KATs by `refl` on SHAVS short messages (0, 1, 55, 56, 64,
119 bytes …). SPEC-REVIEW extended line by line.

## 4. The contracts (C's result, INTERFACES.md "C's result" strengthened)

```rust
// jose_b64
pub fn encode_url(x: &[u8]) -> Vec<u8>              ensures { result ≡ specs.encode_url x.now }
pub fn decode_url(s: &[u8]) -> Option<Vec<u8>>      ensures { result ≡ specs.decode_url s.now }
pub fn encode_std / decode_std                       // the same, padded standard alphabet
// jose_pem
pub fn encode_cert(der: &[u8]) -> Vec<u8>           requires { der non-empty } ensures { result ≡ specs.encode_cert der.now }
pub fn decode_chain(text: &[u8]) -> Option<Vec<Vec<u8>>>  ensures { result ≡ specs.decode_chain text.now }
// jose_json
pub fn parse(input: &[u8]) -> Option<Vec<Event>>    ensures { result ≡ specs.parse input.now }
// sha2 (rattle-sha2 sha256 branch)
pub fn sha256(data: &[u8], out: &mut [u8; 32])      requires { length data.now ≤ 2 ^ 61 - 1 }
                                                     ensures  { out.new ≡ fips256.sha256 data.now }
```

`jose_jws` (`log` is the operation's own `CryptoLog`; `Entry(…)` is `specs.sig.entry`):

```rust
pub enum KeyRef { Jwk(Public65), Kid(Vec<u8>) }
pub struct ProtectedHeader { nonce: Vec<u8>, url: Vec<u8>, key: KeyRef }   // alg is always ML-DSA-65
pub struct JwsVerified { header: ProtectedHeader, payload: Vec<u8>, entry: usize,
                         ghost ok: { … (header, payload) ≡ specs.jws.decode body … } }
pub enum JwsError { Malformed, BadSignatureAlgorithm, BadPublicKey, WrongUrl,
                    AccountDoesNotExist, BadSignature, LogFull }

pub trait KeyLookup {
    ghost accounts: { Self → List ℕ → Option (List ℕ) };
    ghost expects_jwk: { Self → Bool };
    fn account_key(&self, kid: &[u8]) -> Option<Public65>  ensures { result ≡ accounts self.now kid.now };
    fn expects_jwk(&self) -> bool                         ensures { result ≡ expects_jwk self.now };
}

pub fn verify_jws<K: KeyLookup>(log: &mut CryptoLog, body: &[u8], expected_url: &[u8], keys: &K)
    -> Result<JwsVerified, JwsError>
  ensures id      { log.new.id ≡ log.old.id }
  ensures refused { (e) → result ≡ Err e → e ∉ {BadSignature, LogFull}
                    → (specs.jws.verdict body.now expected_url.now (accounts keys.now) (expects_jwk keys.now) ≡ Err e)
                      × (log.new.entries ≡ log.old.entries) }
  ensures ok      { result ≡ Ok j → verdict … ≡ Ok (j.header, j.payload, pk)
                    × (j.header, j.payload) ≡ specs.jws.decode body.now × j.header.url ≡ expected_url.now
                    × j.entry ≡ length log.old.entries
                    × log.new.entries ≡ log.old.entries ++ [Entry(Verify, Jws, pk, specs.jws.signing_input body.now, specs.jws.sig body.now, true)] }
  ensures bad     { result ≡ Err BadSignature → verdict … ≡ Ok (h, p, pk)
                    × log.new.entries ≡ log.old.entries ++ [Entry(Verify, Jws, pk, signing_input, sig, false)] }
  ensures full    { result ≡ Err LogFull ↔ (verdict … is Ok) × LOG_LIMIT ≤ length log.old.entries;  log unchanged }
```

So the contract is **two-sided and total**: every refusal is the twin's first failing row, with
the log unchanged; `Ok` and `BadSignature` are exactly the cases where the verdict passed and the
one new entry's `ok` is true or false. With the I1 wrapper's equation, the accepting decision is
an `ok` entry for exactly (Jws, the selected key, the received signing input, the received
signature), appended during this call (O2 above the wrapper). O1: the message is built by the
wrapper from the two received strings; the key is the `jwk` or `KeyLookup`'s answer for the
`kid`. Inside the wrapper: H-WRAP-VERIFY. Primitive: H-MLDSA-VERIFY.

```rust
pub enum ProtectedNonce { Unparseable, Missing, NotText, Nonce(Vec<u8>) }
pub fn protected_nonce(body: &[u8]) -> ProtectedNonce      // F's rows 4–5, the same R4 step as `check`
  ensures { result ≡ specs.jws.protected_nonce body.now }

pub fn thumbprint(pk: &Public65, out: &mut [u8; 32])
  ensures { out.new ≡ fips256.sha256 (specs.jws.thumbprint_input pk.now) }
pub fn key_authorization(token: &[u8], pk: &Public65) -> Vec<u8>     // token ‖ "." ‖ b64url(thumbprint)
  ensures { result ≡ token.now ++ (46 ∷ encode_url (fips256.sha256 (thumbprint_input pk.now))) }

pub enum SignKey<'a> { Jwk, Kid(&'a [u8]) }
pub fn sign_jws(log: &mut CryptoLog, k: &AccountKey, nonce: &[u8], url: &[u8], key: SignKey,
                payload: &[u8], rnd: Rnd32) -> Result<Vec<u8>, SignJwsError>
  // Refuses (no log change) a nonce, url or kid that is not printable ASCII without `"` and `\`,
  // or sizes beyond the profile. Otherwise builds the header JSON (members alg, nonce, url,
  // jwk|kid), its base64url P, the payload's base64url Q, calls the I1 wrapper once on (P, Q),
  // and returns {"protected":"P","payload":"Q","signature":"S"}.
  ensures { result ≡ Ok b → log.new.entries ≡ log.old.entries ++ [Entry(Sign, Jws, k.public, specs.jws.signing_input b, s, true)]
            × specs.jws.sig b ≡ s × b ≡ specs.jws.serialize nonce url key payload s }
  // and the wrapper's error equations otherwise.
```

The round trip `specs.jws.decode (serialize …) ≡ Some (header, payload)` is a twin-level
theorem target (§6, P9); until proved it is **Tested only** (every signed body is verified back
by the driver's `roundtrip` command, and by OpenSSL, §7).

## 5. Interface notes (spellings; no frozen text changes)

### 5.1 Error mapping (for F)

| `JwsError` | ACME.md row | F's response |
|---|---|---|
| `Malformed` | 4 or 8 | `400 malformed` |
| `BadSignatureAlgorithm` | 6 | `400 badSignatureAlgorithm`, `algorithms: ["ML-DSA-65"]` |
| `BadPublicKey` | 7 | `400 badPublicKey` |
| `WrongUrl` | 9 | `401 unauthorized` + `WWW-Authenticate` |
| `AccountDoesNotExist` | 10 | `400 accountDoesNotExist` |
| `BadSignature` | 11 | `401 unauthorized` + `WWW-Authenticate` |
| `LogFull` | — | `500 serverInternal` (proposed **C-CR1**, mirroring B-CR4) |

### 5.2 Proposed change requests (to WORKSTREAMS.md, not applied)

- **C-CR1 (INTERFACES.md "C's result", ACME.md request errors; affects F).** `JwsError::LogFull`:
  a full log is never reported as a bad signature; F maps it to `500 serverInternal`
  (as B-CR4 did for `CsrError`).
- **C-CR2 (ACME.md row 8 wording; affects F).** The key-form rule of RFC 8555 §6.2 (`jwk` only on
  newAccount, `kid` elsewhere) is decided inside `verify_jws` through `KeyLookup::expects_jwk`,
  as `Malformed`, after the shape checks and before the url check (R8′). INTERFACES' F section
  already places the rule in key resolution; this fixes its position in the order.

### 5.3 `KeyLookup`

F implements it per route: `expects_jwk` is true exactly on newAccount; `account_key(kid)` is
the account key whose account URL is exactly `kid`, or `None`. C never stores accounts.

## 6. Proof targets, in dependency order

| # | Target | Crate | Owner |
|---|---|---|---|
| P1 | `encode_*`/`decode_*` compute the twin, total, no overflow | `jose_b64` | worker B |
| P2 | Twin exactness: `decode s ≡ Some x ↔ encode x ≡ s` (both forms) | `jose_b64` | worker B |
| P3 | PEM twin exactness; `encode_cert`/`decode_chain` compute the twin | `jose_pem` | worker B |
| P4 | `parse` computes the JSON twin, total; KATs | `jose_json` | worker J |
| P5 | `sha256` computes the SHA-256 twin for every input below the bound; schedule = FIPS 180-4; KATs | rattle-sha2 `sha256` | worker S |
| P6 | Envelope, header and AKP decoding over events compute the twin's `check` | `jose_jws` | lead |
| P7 | `verify_jws` two-sided contract (§4), O1/O2 above the wrapper | `jose_jws` | lead |
| P8 | `thumbprint`, `key_authorization`, `protected_nonce` | `jose_jws` | lead |
| P9 | `sign_jws` equations; twin round trip `decode (serialize …)` | `jose_jws` | lead (P9's round trip is a stretch target) |
| P10 | The driver `josecli` builds (verdict); exit code is the verdict | `cli` | lead |

No `prove!`-only facts in any claim, no axioms, no `unproved`, no raised limits. Open goals are
recorded with file and goal name.

## 7. Tests (all on `bazel-bin/cli/josecli`, `python3 -I`, stdlib only)

- `b64.py`: RFC 4648 §10 vectors; differential against Python `base64` on random bytes
  (lengths 0–3,400, both forms); every refusal class (alphabet, padding, length mod 4, trailing
  bits, whitespace); decode∘encode identity and encode∘decode identity on accepted inputs.
- `pem.py`: OpenSSL-generated certificates (the Wave 0 chain recipe) round-trip; CRLF, blank
  line, trailing text, wrong label, 65-character line, missing final LF refused; adjacent chain.
- `json.py`: accepted and refused corpora (the KAT list plus JSONTestSuite-style cases written
  here); differential against Python `json` with an `object_pairs_hook` that refuses duplicates,
  on random documents in the subset.
- `sha256.py` (rattle-sha2 worktree): CAVP SHAVS SHA-256 short and long messages, Monte Carlo,
  ACVP SHA2-256 AFT/MCT (byte-oriented), differential against `hashlib`.
- `thumbprint.py` (**first milestone**): the RFC 9964 Appendix A.1 ML-DSA-44/65/87 JWKs —
  `kid` = base64url(SHA-256(`{"alg":…,"kty":"AKP","pub":…}`)) recomputed **independently with
  `hashlib`** from the specified bytes, compared with the RFC's `kid` and with the driver; the
  ML-DSA-65 example's `pub` also checked against `generate` from the all-zero seed through the
  shared crate.
- `jws.py` (**first milestone**): the RFC 9964 A.1 ML-DSA-65 example JWS verified over its
  original signing input; sign-then-verify; every refusal row (duplicate member in envelope and
  header, `jwk`+`kid`, neither, wrong `url` (port, path, trailing slash), non-canonical
  base64url in each component, `priv`, `b64`, `crit`, `typ`, `header`, `signatures`, extra
  envelope member, wrong signature length, a 1-bit signature change, a changed payload
  character, a header re-serialized with different whitespace or member order (must still
  verify over the received bytes, and a signature over the re-serialization must not));
  POST-as-GET (`payload` = `""`) versus `{}` (`e30`): different payloads, each verifies only
  with its own signature; `LogFull` at 256; the order of refusals when several apply.
- `interop.py`: OpenSSL 3.5.5 ML-DSA-65 (`openssl pkeyutl -sign/-verify -rawin`, empty
  context) over the signing input, **both directions**: a JWS signed by `josecli` verified by
  OpenSSL with the `pub` from the JWK (SPKI built in the test), and a signature by OpenSSL over a
  signing input that `josecli` then verifies as a JWS.
- `protocol.py`: driver protocol (malformed lines → exit 2, I/O → exit 1).

Seeds: fixture names only (`FixtureEntropy`), recorded in each test.

## 8. Planted bugs (in disposable copies; recorded in `docs/PROOFS.md` as bug | where | caught by)

Mandatory (CONVENTIONS.md, C row and the all-consumers row), each as an exact patch:

| # | Plant | Expected catch |
|---|---|---|
| M1 | signature verified over a re-serialized header (`encode_url(serialize(parsed header))` in place of the received string) | proof (P7, signing input) and `jws.py` (whitespace/order case) |
| M2 | the `url` check skipped | proof (P7 `refused`/`ok`) and `jws.py` |
| M3 | `kid` and `jwk` both accepted | proof (P6) and `jws.py` |
| M4 | a duplicate member silently overwritten (last wins) in the parser | proof (P4) and `json.py`/`jws.py` |
| M5 | non-canonical base64url accepted (trailing bits ignored) | proof (P1) and `b64.py` |
| M6 | a SHA-256 round constant changed | proof (P5) and `sha256.py` |
| M7 | `verify_jws` returns `Ok` without its `ok` entry (`true` in place of the wrapper's result) | proof (P7) |
| M8 | an entry for a different message, key, signature or purpose (4 plants) | proof (P7) |
| M9 | an entry from before the operation (reusing an earlier `ok` entry index) | proof (P7, `entry ≡ length log.old`) |

Plus twin plants (a changed alphabet entry; depth limit 5; `priv` allowed in the AKP rule; the
thumbprint member order `kty, alg, pub`), the `LogFull` mapping to `BadSignature`, and PEM CRLF
accepted. "Neither" is a finding.

## 9. Milestones and commits

| M | Content | Target time (UTC) |
|---|---|---|
| M0 | Plan, skeleton, worktree; Astra plan review launched | 18:10 |
| M1 | First milestone: RFC 9964 thumbprint vectors (hashlib) and original-byte JWS verification on the driver (tests green; proofs may be open) | 20:00 |
| M2 | Twins with KATs proved (b64, pem, json, jws, sha256) | 20:30 |
| M3 | Implementations proved: P1–P5 (workers), P6–P8 (lead) | 22:30 |
| M4 | Driver verdict, all tests, interop, plants recorded, claims tables | 23:15 |
| M5 | Astra conformance review on a fixed revision; dispositions; handoff | 00:20 |

At each milestone, commit what is proved. If time runs out, the claims table marks each
unfinished target **Open** with its first open goal and file.

## 10. Delegation

Three Senior workers (Opus 5.5, high effort), each reporting to the lead. Briefs give the role (Implementing, Senior), the intent, the frozen invariants above,
the stop line and the build rules.

| Worker | Scope | Where | Stop line |
|---|---|---|---|
| S | SHA-256 (§3.5, P5, M6, `sha256.py`, claims table, PORTING/SPEC-REVIEW/PROOFS) | `../rattle-sha2-sha256`, branch `sha256`, its own output base | commits on `sha256` only; never `main`, never push |
| B | base64 (both forms) and PEM (§3.1–3.2, P1–P3, M5, `b64.py`, `pem.py`) | `rattle-jose/b64`, `pem`, `cli/src/{b64,pem}.rt`, its tests | touches only its paths; commits only its paths |
| J | JSON subset (§3.3, P4, M4, `json.py`) | `rattle-jose/json`, `cli/src/json.rt`, its tests | the same |

The lead owns `jws/`, `cli/src/main.rt`, the shared docs, the claims table, the Astra reviews
and every frozen-document proposal. Workers B and J share the rattle-jose checkout and its one
Bazel server; final verdict builds happen with no worker editing.

## 11. Risks

| Risk | Mitigation |
|---|---|
| One build slot shared by four builders and the A/F lead | small `.dev` targets per crate; verdict builds batched; waits are expected |
| JSON parser proof (nesting, UTF-8, escapes) is the largest | event-list model; twin structured like the code; KATs first; Open goals recorded precisely |
| SHA-256 proof effort | reuse the SHA-512 proof structure (32-bit instances), one-shot only |
| Kernel evaluation of full-size JWS or 2.6 KB SHA-256 exceeds the step limit | twin KATs on small stand-ins; full-size vectors are tests |
| `sign_jws` round trip through the parser is hard to prove | serializer equation proved; round trip tested, stretch target |
| Signing input ambiguity (escaped characters inside the JSON strings) | the twin uses string values after unescaping; documented in SPEC-REVIEW |
| Editing during a build | workers touch only their crates; the final verdict build runs quiescent |

## 12. Claims table (initial; maintained in README.md)

Every row starts **Open** and names its target (P1–P10). Statuses per CONVENTIONS.md.

## 3.4′ The JWS twin as built (`jws/specs/Jws.antt`, revision 2)

Over jose_json's `parse`, jose_obj's `object`/`lookup`/`lookup_text` (each member's value seen
as `VText s`, `VFlat` pairs of strings, or `VOther`) and jose_b64's `decode_url`:

| Row | Twin | Refusal |
|---|---|---|
| R4 | `read_protected body`: `length body ≤ 32,768`; `parse body`; `object`; `protected` is `VText p`; `decode_url p` of at most 4,096 bytes; `parse`; `object` → `(p, efs, hfs)` | `Unreadable` |
| R6 | `alg_ok hfs`: `alg` is `VText` equal to `ML-DSA-65` | `BadSignatureAlgorithm` |
| R7 | `jwk_ok hfs`: no `jwk`, or `VFlat kvs` with `akp kvs` (3 pairs; `kty` = `AKP`, `alg` = `ML-DSA-65`, `pub` canonical base64url of 1,952 bytes) | `BadPublicKey` |
| R8 | `header_of hfs` (4 members; `nonce`, `url` strings; `url` ≤ 256 bytes; `key_ref`: `jwk` without `kid`, or `kid` string without `jwk`) and `body_of efs` (3 members; `payload` canonical base64url ≤ 12,288 bytes; `signature` canonical base64url of 3,309 bytes) | `Malformed` |
| R9 | `resolve`: `same url expected` | `WrongUrl` |
| R10 | `resolve`: `jwk` iff the route expects one | `WrongKeyForm` |
| R10 | `resolve`: `kid` → `accounts kid` | `AccountDoesNotExist` |

`check` is R4–R8 (`Result Checked Refusal`, `Checked = (header, payload bytes, p, q, sig)`);
`decode`, `Accepts`, `signing_input` (`p ++ "." ++ q`) and `sig` are its projections; `verdict` is
`check` then `resolve`, giving the selected key; `protected_nonce` reads `nonce` from
`read_protected`'s header.

## 4′ The contracts as built

```rust
// jose_jws (jws/src/lib.rt). Refusal = Unreadable | BadSignatureAlgorithm | BadPublicKey |
// Malformed | WrongUrl | WrongKeyForm | AccountDoesNotExist; JwsError = Refused(Refusal) |
// LogFull | BadSignature; KeyRef = Jwk(Public65) | Kid(Vec<u8>).
pub fn check(body: &[u8]) -> Result<Checked, Refusal>          ensures { result ≡ jws.check body.now }
pub fn protected_nonce(body: &[u8]) -> ProtectedNonce          ensures { result ≡ jws.protected_nonce body.now }
pub trait KeyLookup { ghost accounts; ghost expects;
    fn account_key(&self, kid: &[u8]) -> Option<Public65> ensures { result ≡ accounts self.now kid.now };
    fn expects_jwk(&self) -> bool                         ensures { result ≡ expects self.now }; }
#[partial]
pub fn verify_jws<K: KeyLookup>(log: &mut CryptoLog, body: &[u8], expected_url: &[u8], keys: &K)
    -> Result<JwsVerified, JwsError>
  // V = jws.verdict body expected_url (accounts keys) (expects keys)
  ensures id      { log.new.id ≡ log.old.id }
  ensures refused { (r) → result ≡ Err (Refused r) → (V ≡ Err r) × (log.new.entries ≡ log.old.entries) }
  ensures full    { result ≡ Err LogFull → (Passed V) × (LOG_LIMIT ≤ length log.old.entries) × (log.new.entries ≡ log.old.entries) }
  ensures bad     { result ≡ Err BadSignature → (k) × (c) × (V ≡ Ok (c, k))
                    × (log.new.entries ≡ log.old.entries ++ [ jws_entry k (signing_input body) (sig body) false ]) }
  ensures ok      { (j) → result ≡ Ok j → (k) × (c) × (V ≡ Ok (c, k)) × (decode body ≡ Some (j.0, j.1))
                    × (j.0.1 ≡ expected_url) × (j.2 ≡ length log.old.entries)
                    × (log.new.entries ≡ log.old.entries ++ [ jws_entry k (signing_input body) (sig body) true ]) }
```

`jws_entry k m s ok` is `specs.sig.entry Verify Jws k m s ok` of the shared crate. Together the
clauses are two-sided: if `V` is a refusal the result is exactly that refusal with the log
unchanged; if `V` passes, the result is `LogFull` (log full, unchanged) or the log gains exactly
one Jws Verify entry over the selected key, the received signing input and signature, at index
`length log.old.entries`, and the result is `Ok` or `BadSignature` as that entry's `ok` is true
or false. O1 is proved (the wrapper builds M from the two received strings; the key is the
`jwk`'s or `account_key`'s); O2 above the wrapper is proved; inside it, H-WRAP-VERIFY; the
primitive, H-MLDSA-VERIFY. The other crates' contracts are in their READMEs' rows (README.md).

## 5′ Interface notes as built

- **F's error mapping:** `Refused(Unreadable)` → `400 malformed`, no nonce identified;
  `Refused(BadSignatureAlgorithm)` → `400 badSignatureAlgorithm`; `Refused(BadPublicKey)` →
  `400 badPublicKey`; `Refused(Malformed)` and `Refused(WrongKeyForm)` → `400 malformed`;
  `Refused(WrongUrl)` and `BadSignature` → `401 unauthorized` with `WWW-Authenticate`;
  `Refused(AccountDoesNotExist)` → `400 accountDoesNotExist`; `LogFull` → `500 serverInternal`.
- **F-side obligations (C-R1 finding 6; THEOREM.md I-7):** the `log` is the operation's own, with
  the id recorded at opening; `accounts` is the current map from account URL (`kid`) to key and
  `expects` is exactly "this route is newAccount"; `expected_url` is the advertised absolute URL
  of the resource the request is dispatched to; the nonce F invalidates is `protected_nonce` of
  the same body; the payload F decodes is `j.payload`. The two-certificate chain check after
  `decode_chain` is F's.
- **Proposals (WORKSTREAMS.md):** C-CR1 (`LogFull` → `500`), C-CR2 (ACME.md row 10 names the
  key-form refusal), C-CR3 (whether the closed member sets need deviation identifiers).
