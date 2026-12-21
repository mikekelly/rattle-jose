# Proofs and planted bugs

## JSON

`bazel build //json:jose_json` checks every claim below; the crate has no axioms, no
`unproved` module and no `proved = False`.

| Claim | Statement | Status |
|---|---|---|
| `parse` computes the twin | `pub fn parse(input: &[u8]) -> Option<Vec<Event>> ensures { result ≡ json.parse input.now }`, `#[total]` (no precondition) | **Proved** |
| `write_text` computes the twin | `pub fn write_text(s: &[u8]) -> Vec<u8> ensures { result ≡ json.write_text s.now }`, `#[total]` | **Proved** |
| Round trip | `write_text-parse : (s : List ℕ) → utf8_ok s ≡ true → length s ≤ max_string → parse (write_text s) ≡ Some [ Text s ]` (`json/lemmas/RoundTrip.antt`) | **Proved** (twin level; with the two contracts it holds of the code) |
| Twin KATs | 69 theorems by `refl` (`json/lemmas/Kats.antt`) | **Proved** |

How the proof goes: each reader in `json/src/lib.rt` returns the index where it stopped and
pushes what it read; its contract says that the twin's reader of the same name, on `drop i
input`, gives the same thing (`specs/Code.antt`). Loops keep `twin(start) ≡ twin(now)` as their
invariant (`proofs/Invariants.antt`); `value` recurses on the depth (its size is `d`).
`proofs/Steps.antt` states each step of the twin's `chars`, `member`, `members`, `items` and
`value` as an equation, and `proofs/Value.antt` answers `value`'s 16 goals with them.

### Planted bugs

**Historical: this first campaign was run in place in the shared checkout, before the disposable-copy
rule was enforced here; every bug below was re-measured in a disposable copy on 20 December 2026
("Re-measurement in a disposable copy", at the end), with the same outcomes unless noted there.**

Each was applied in place under the marker `PLANTING` (`tests/mutations_json.py NAME`), checked
with `tools/b build //json:jose_json`, and reverted with `git checkout -- json/`. For the code
plants, `tests/json.py` was also run on a driver built from the planted code without proofs
(`proved = False` in the working tree only, under the marker; never committed).

| Bug | Where | Caught by |
|---|---|---|
| **Mandatory (M4)** a duplicate member not detected: both members kept, so a reader that collects members into a map takes the last (`seen_has` check removed) | `json/src/lib.rt` `value` | proof (`value`'s members steps no longer check: the fact `seen_has seen name ≡ false` that `member-some` needs is gone, and is false on `{"a":"","a":""}`); `tests/json.py` (3 KATs, 6 corpus documents, 314 random) |
| **M4b** duplicates compared as never equal (`seen_has` answers false on a match) | `json/src/lib.rt` `seen_has` | proof (`seen_has` goal `returns-then-same`); `tests/json.py` (as M4) |
| depth limit off by one (`MAX_DEPTH + 1`) | `json/src/lib.rt` `parse` | proof (`parse` goal `returns`); `tests/json.py` (2 KATs, the depth-5 limit cases, 22 random) |
| a lone low surrogate `\uDC00` accepted (written as ED B0 80) | `json/src/lib.rt` `after_u` | proof (`after_u` goal `returns`); `tests/json.py` (KAT `lone-low`, 5 random) |
| an overlong sequence accepted (C0, C1 given width 2) | `json/src/lib.rt` `width` | proof (`width` goal `returns`); `tests/json.py` (KAT `overlong-c0`, a corpus document, a `write_text` read-back) |
| a number accepted (a digit read as an empty string) | `json/src/lib.rt` `scalar` | proof (`scalar` goal `returns`); `tests/json.py` (KATs `number`, `minus-zero`, 2 corpus documents, 1 random) |
| trailing garbage accepted (`k <= len` for `k == len`) | `json/src/lib.rt` `parse` | proof (`parse` goal `returns`); `tests/json.py` (3 KATs, 8 corpus documents, 208 random) |
| the twin's duplicate check removed | `json/specs/Rfc8259.antt` `member` | KATs `refuse-duplicate`, `refuse-duplicate-escaped`, `refuse-duplicate-not-adjacent` (the code is unchanged, so the tests cannot see it) |
| the twin's depth limit 5 | `json/specs/Rfc8259.antt` `max_depth` | KATs `refuse-depth-5`, `refuse-depth-5-arrays` (code unchanged) |

None was caught by neither.

## base64

`bazel build //b64:jose_b64` checks every claim below; the crate has no axioms, no `unproved`
module and no `proved = False`.

| Claim | Statement | Status |
|---|---|---|
| `encode_url` computes the twin | `pub fn encode_url(x: &[u8]) -> Vec<u8> ensures { result ≡ specs.encode_url x.now }`, `#[total]`, no `requires` | **Proved** |
| `decode_url` computes the twin | `pub fn decode_url(s: &[u8]) -> Option<Vec<u8>> ensures { result ≡ specs.decode_url s.now }`, `#[total]`, no `requires` | **Proved** |
| `encode_std` computes the twin | `pub fn encode_std(x: &[u8]) -> Vec<u8> ensures { result ≡ specs.encode_std x.now }`, `#[total]`, no `requires` | **Proved** |
| `decode_std` computes the twin | `pub fn decode_std(s: &[u8]) -> Option<Vec<u8>> ensures { result ≡ specs.decode_std s.now }`, `#[total]`, no `requires` | **Proved** |
| Exactness, url form | `decode_url-exact : (s x : List ℕ) → Bytes x → (decode_url s ≡ Some x) ↔ (encode_url x ≡ s)` (`b64/lemmas/Exact.antt`) | **Proved** |
| Exactness, standard form | `decode_std-exact : (s x : List ℕ) → Bytes x → (decode_std s ≡ Some x) ↔ (encode_std x ≡ s)` | **Proved** |
| Lengths | `encode_url-length : length (encode_url x) ≡ url_length (length x)`, `encode_std-length` likewise | **Proved** |
| Decoding gives bytes | `decode_url-bytes : decode_url s ≡ Some x → Bytes x`, `decode_std-bytes` likewise (C-R2 finding 11) | **Proved** |
| Only alphabet characters | `encode_url-alphabet : Bytes x → InAlphabet true false (encode_url x)` (every character is in Table 2, no `=`); `encode_std-alphabet : Bytes x → InAlphabet false true (encode_std x)` (Table 1 or `=`) | **Proved** |
| Twin KATs | 82 theorems by `refl` (`b64/lemmas/Kats.antt`) | **Proved** |

Each direction of exactness is also a theorem of its own: `decode_url-encode_url : Bytes x →
decode_url (encode_url x) ≡ Some x` and `encode_url-decode_url : decode_url s ≡ Some x →
encode_url x ≡ s` (no hypothesis), and the same for `_std`. `Bytes x` is
`(i b : ℕ) → get_elem? x i ≡ Some b → b < 2 ^ 8`, which is Rattle's `EachItem ℕ (λ item. item
< 2 ^ 8) x`: a caller passes the `ranges` fact of its `&[u8]` or `Vec<u8>`.

How the proof goes: the helpers (`sym`, `val`, `put_*`, `take*`) are proved by the default
tactic against the twin pieces of the same names. Each public function is one index loop over
full groups with the invariant "what is written, joined to the twin on what is left, is the
twin on all" (`proofs/Invariants.antt`); `proofs/Steps.antt` states how the twin reads a group
in the middle of its input and how it reads the end. The exactness proofs invert each decoder
piece (`inv2`, `inv3`, `inv4`: a group that decodes is the encoding of what it decodes to) and
run each encoder piece back (`fwd2`, `fwd3`, `fwd4`), by induction three bytes or four
characters at a time.

## PEM

`bazel build //pem:jose_pem` checks every claim below; no axioms, no `unproved`, no
`proved = False`.

| Claim | Statement | Status |
|---|---|---|
| `encode_cert` computes the twin | `pub fn encode_cert(der: &[u8]) -> Vec<u8> ensures { result ≡ specs.encode_cert der.now }`, `#[total]`, **no `requires`** (the twin is total; an empty DER gives BEGIN ++ END, which `decode_chain` refuses) | **Proved** |
| `decode_chain` computes the twin | `pub fn decode_chain(text: &[u8]) -> Option<Vec<Vec<u8>>> ensures { result ≡ specs.decode_chain text.now }`, `#[total]`, no `requires` | **Proved** |
| Exactness | `decode_chain-exact : (t : List ℕ) (ds : List (List ℕ)) → AllBytes ds → (decode_chain t ≡ Some ds) ↔ ((filled ds ≡ true) × (encode_chain ds ≡ t))` (`pem/lemmas/Exact.antt`) | **Proved** |
| Exactness, plain words | `decode_chain-exact-plain : … → (decode_chain t ≡ Some ds) ↔ ((ds ≢ []) × ((i : ℕ) (d : List ℕ) → get_elem? ds i ≡ Some d → d ≢ []) × (encode_chain ds ≡ t))` | **Proved** |
| Decoding gives bytes | `decode_chain-bytes : decode_chain t ≡ Some ds → AllBytes ds` (C-R2 finding 11) | **Proved** |
| Twin KATs | 28 theorems by `refl` (`pem/lemmas/Kats.antt`) | **Proved** |

`encode_chain [] = []`, `encode_chain (d ∷ ds) = encode_cert d ++ encode_chain ds` (the brief's
`concat (map encode_cert ds)`); `AllBytes ds` is `Bytes` of each DER.

How the proof goes: the code mirrors the twin (a column counter for `wrap`, the same fuel for
`parse_f`, re-encoding and a byte comparison for `accept`), each loop with a "done so far, twin
on the rest" invariant. Exactness: base64 has no `-` and no LF (`clean-encode_std`), so the
lenient reader reads back exactly what the encoder wrote (`body-wrap`, `parse-chain`, with
`decode_std-encode_std` from `jose_b64`), and acceptance means the text equals the encoding
(`same-true`).

### Planted bugs (base64 and PEM)

**Historical: this first campaign was run in place in the shared checkout, before the disposable-copy
rule was enforced here; every bug below was re-measured in a disposable copy on 20 December 2026
("Re-measurement in a disposable copy", at the end), with the same outcomes unless noted there.**

Each was applied in place under the marker `PLANTING` (`tests/mutations_b64.py NAME`), checked
with the crate's trial (`tools/b run //b64:jose_b64.dev` or `//pem:jose_pem.dev`), and reverted
with `git checkout -- b64 pem`. Each was also built, under the marker, into a stand-in driver
without proofs (an untracked `rattle_binary` with `proved = False` over `//b64:jose_b64`,
`//pem:jose_pem` and a copy of `cli/src/b64.rt`; never committed), on which `tests/b64.py` and
`tests/pem.py` were run; the failure counts are theirs. None was caught by neither, and every
one by a test as well.

| Bug | Where | Caught by |
|---|---|---|
| **Mandatory (M5)** non-canonical base64url accepted: unused bits ignored in a final group of 2 or 3 characters (`QR` read as `QQ`), url form only | `b64/src/lib.rt` `take2`, `take3` | proof (`take2` and `take3` goal `returns`); `tests/b64.py` (516 failures: every non-canonical last character of a final group of 2 or 3, `QR`, …) |
| `=` accepted at the end of url form (one trailing `=` dropped) | `b64/src/lib.rt` `decode_url` | proof (`decode_url` goal `loop-n-init`); `tests/b64.py` (171 failures) |
| `+` accepted in url form | `b64/src/lib.rt` `val` | proof (`val` goal `returns-clause-equal`); `tests/b64.py` (90 failures) |
| twin alphabet entry changed: 62 in the standard alphabet is `,` (44), in the twin's `sym` and `val` and, consistently, in the code (so every contract and the exactness theorems still hold) | `b64/specs/Rfc4648.antt`, `b64/src/lib.rt` | KATs (`kat-enc-std-fbff`, `kat-dec-std-fbff`, `kat-accept-std-Zm_plus_v`), not the proofs; `tests/b64.py` (13,622 failures) and `tests/pem.py` (1,355) |
| twin: the unused-bits rule dropped for a final group of two characters, the code following it | `b64/specs/Rfc4648.antt` `bytes2`, `b64/src/lib.rt` `take2` | exactness proof (`inv2-at` no longer type-checks: `encode_url-decode_url` is false for `QR`) and KATs (`refuse-url-QR`, `refuse-url-Zh`, `refuse-std-Zh_eq_eq`, `refuse-std-QR_eq_eq`); `tests/b64.py` (506 failures) |
| PEM CRLF accepted: CRs removed before reading | `pem/src/lib.rt` `decode_chain` | proof (`decode_chain` goals `returns-in-None`, `returns-then-not-filled`, `returns`); `tests/pem.py` (4 failures: the CRLF refusals) |
| PEM lines of 65 characters (a final line of 65 included) written and accepted | `pem/src/lib.rt` `push_lines` | proof (`push_lines` goal `loop-c-preserved`); `tests/pem.py` (1,346 failures) |
| PEM: the comparison with the re-encoding skipped (whatever the lenient reader reads is accepted) | `pem/src/lib.rt` `decode_chain` | proof (`decode_chain` goal `returns`); `tests/pem.py` (14 failures) |
| PEM twin: `accept` without the comparison, the code following it | `pem/specs/Rfc7468.antt` `accept`, `pem/src/lib.rt` | exactness proof (`accept-cond`, `decode-encode`) and KATs (8 refusals, such as `refuse-blank-between`); `tests/pem.py` (14 failures) |

## Thumbprint

`bazel build //thumb:jose_thumb` checks every claim below; no axioms, no `unproved`, no
`proved = False`. `specs.*` is `thumb/specs/Thumb.antt`; `sha256` is rattle-sha2's twin
`Rattle.fips180.specs.Sha256.sha256` (worktree `sha256` at `bdeba18`), which its `sha2::sha256`
is proved to compute.

| Claim | Statement | Status |
|---|---|---|
| The thumbprint's input | `pub fn thumbprint_input(pk: &Public65) -> Vec<u8> ensures value { result ≡ specs.thumbprint_input pk.now } ensures size { length result ≡ 2643 }`, where `thumbprint_input pk = {"alg":"ML-DSA-65","kty":"AKP","pub":"` ++ `encode_url pk` ++ `"}` | **Proved** |
| The thumbprint | `pub fn thumbprint(pk: &Public65, out: &mut [u8; 32]) ensures { out.new ≡ specs.thumbprint pk.now }`, `thumbprint pk = sha256 (thumbprint_input pk)` | **Proved** (given rattle-sha2's `sha256` contract, itself proved in that crate) |
| The thumbprint as a `kid` | `pub fn thumbprint_b64(pk: &Public65) -> Vec<u8> ensures { result ≡ rfc.encode_url (specs.thumbprint pk.now) }` | **Proved** |
| The key authorization | `pub fn key_authorization(token: &[u8], pk: &Public65) -> Vec<u8> ensures { result ≡ specs.key_authorization token.now pk.now }`, `key_authorization token pk = token ++ (46 ∷ encode_url (thumbprint pk))`; no `requires` (the SHA-256 input is always 2,643 bytes) | **Proved** |
| Twin KATs | 4 theorems by `refl` on the input's shape for short stand-in keys (`thumb/lemmas/Kats.antt`); SHA-256 itself is not evaluated in the kernel | **Proved** |
| RFC 9964 A.1 thumbprints | the three `kid`s recomputed with `hashlib` over the exact input bytes (ML-DSA-44, -65, -87), and the driver's `thumbprint` of the ML-DSA-65 key equal to its `kid` (`tests/thumbprint.py`, 89 checks) | **Tested** |
| RFC 9964 A.1 JWS | the published ML-DSA-65 JWS verifies through the I1 wrapper on its exact P and Q; seven changes fail (`tests/rfc9964.py`, 11 checks) | **Tested** |

### Planted bugs (thumbprint)

**Historical: this first campaign was run in place in the shared checkout, before the disposable-copy
rule was enforced here; every bug below was re-measured in a disposable copy on 20 December 2026
("Re-measurement in a disposable copy", at the end), with the same outcomes unless noted there.**

Each was applied in place under the marker `PLANTING.B` (`tests/mutations_thumb.py NAME`),
checked with `tools/b run //thumb:jose_thumb.dev`, and reverted with `git checkout -- thumb`;
then built, under the marker, into an untracked copy of the driver with `proved = False`
(never committed), on which `tests/thumbprint.py` was run.

| Bug | Where | Caught by |
|---|---|---|
| member order `kty, alg, pub`, in the twin and consistently in the code | `thumb/specs/Thumb.antt` `PREFIX`, `thumb/src/lib.rt` | KATs (all 4 `kat-input-*`), not the proofs; `tests/thumbprint.py` (77 failures, the RFC 9964 `kid` first) |
| member order `kty, alg, pub` in the code only | `thumb/src/lib.rt` `thumbprint_input` | proof (`thumbprint_input` goal `returns`); `tests/thumbprint.py` (77) |
| `pub` encoded with padding (jose_b64's padded encoder) | `thumb/src/lib.rt` `thumbprint_input` | proof (`returns`, `returns-clause-size`); `tests/thumbprint.py` (77) |
| thumbprint written in the standard alphabet with padding | `thumb/src/lib.rt` `thumbprint_b64` | proof (`thumbprint_b64` goal `returns`); `tests/thumbprint.py` (77) |
| key authorization without its `.` | `thumb/src/lib.rt` `key_authorization` | proof (`key_authorization` goal `returns`); `tests/thumbprint.py` (10) |

## Object members

`bazel build //obj:jose_obj` checks every claim; no axioms, no `unproved`.

| Claim | Statement | Status |
|---|---|---|
| `object` computes the twin | `pub fn object(evs: &[Event]) -> Option<Vec<(Vec<u8>, Val)>> ensures { result ≡ obj.object evs.now }`, `#[total]` | **Proved** |
| `lookup` | `ensures value { obj.lookup name.now fields.now ≡ code.second_at fields.now result }`, `ensures bound { code.below fields.now result }` | **Proved** |
| `lookup_text` | the same over `obj.lookup_text` | **Proved** |
| Twin KATs | 13 theorems by `refl` (`obj/lemmas/Kats.antt`) | **Proved** |

The code mirrors the twin's fuel (`members` gets the number of events after the BeginObj) with a
counter, so no fuel-adequacy proof is needed; `skip` (internal) requires `1 ≤ i`, which bounds
its depth counter below the address space.

**Direct tests (21 December 2026).** The verifier reaches `object` only on event lists that
`jose_json::parse` gives, where a flat reader that takes a member object with a non-string value
gives the same refusal as one that does not, and where nothing ever follows the object's Close.
So until now no test could see two of the plants below. The driver's `obj EVENTS` runs `object` on
any event list, and `tests/obj.py` compares it with a Python transliteration of the twin: 24
written cases (member objects whose values are literals, arrays or objects; events after the
Close; lists that are not one object), the event lists of random documents, parsed by the
driver's `json` (with and without a Close appended), and 4,000 random lists per seed. Seed 1:
24, 588 and 4,000 lists; seed 2: 24, 532 and 4,000; 0 failures. Re-measured with the plants
("Re-measurement of 21 December 2026", at the end), it fails on both.

**Historical: this first campaign was run in place in the shared checkout under a worker's marker,
before the disposable-copy rule was enforced here; every bug below was re-measured in a disposable
copy on 20 December 2026 ("Re-measurement in a disposable copy", at the end).**

| Bug (`tests/mutations_obj.py`) | Where | Caught by |
|---|---|---|
| a member object with a non-string value read as flat | `obj/src/lib.rt` `flat` | proof (`flat` goal `loop-j-preserved`) |
| events after the object's Close accepted | `obj/src/lib.rt` `object` | proof (`object` goal `returns-then-i-len-2`) |
| `lookup` answers the index after the match | `obj/src/lib.rt` `lookup` | proof (`lookup` goals `returns-then-same`, its bound) |
| the twin's flat reader takes a literal for a string | `obj/specs/Obj.antt` `flat` | KATs `kat-not-flat`, `kat-nested` |

## Signing

`bazel build //sign:jose_sign` checks every claim; no axioms, no `unproved`. `sign_jws` is
`#[partial]` because the I1 wrapper is: its contract is for calls that return.

| Claim | Statement | Status |
|---|---|---|
| Refusal | `(result ≡ Err Refused) ↔ (twin.admissible k nonce url key payload ≡ false)`, and then the log is unchanged | **Proved** |
| Full log | `(result ≡ Err LogFull) ↔ (admissible ≡ true) × (LOG_LIMIT ≤ length log.old.entries)`, and then the log is unchanged | **Proved** |
| Failed signing | `result ≡ Err (Signing e)` → the log gains exactly the wrapper's failed Sign entry over `msg.jws P Q` (`P = twin.protected k nonce url key`, `Q = encode_url payload`) | **Proved** |
| Success | `result ≡ Ok b` → for some `s`, the log gains exactly `entry Sign Jws k (msg.jws P Q) s true`, and `b ≡ twin.serialize P Q (encode_url s)` | **Proved** |
| Log id | `log.new.id ≡ log.old.id` | **Proved** |
| Twin KATs | 11 theorems by `refl` (`sign/lemmas/Kats.antt`): both header forms with escaping, P, the body, and the bounds (nonce 256/257, payload 12,289, a full-size key with short texts and with 2×256 escaped control bytes) | **Proved** |
| Round trip over the JWS twin | `check-jwk`, `check-kid` (`sign/lemmas/RoundTrip.antt`): for admissible inputs, a 1,952-byte key (jwk form), a 3,309-byte `s` and byte inputs (`small`), `Jws.check (serialize P Q (encode_url s)) ≡ Ok ((nonce, url, key'), payload, P, Q, s)` with `key'` = `Jwk pk` or `Kid kid`; `read-back-jwk`/`read-back-kid`: `Jws.decode` gives the header and payload, `Jws.signing_input` is `msg.jws P Q` (the message of `sign_jws`'s Sign entry) and `Jws.sig` is `s` | **Proved** |

`tests/sign.py`: 347 requests, 96 bodies checked with Python alone (exact text, canonical
base64url, header bytes and members, `json` round trip of every text) and each signature equal to
`jwssignraw` on the same P and Q and accepted by `i1verifyjws`; every bound on both sides
(nonce, url, kid 256/257; payload 12,288/12,289; header 4,095/4,096/4,097); non-UTF-8 texts;
random inputs (seed 5). PASS.

**Historical: this first campaign was run in place in the shared checkout under a worker's marker,
before the disposable-copy rule was enforced here; every bug below was re-measured in a disposable
copy on 20 December 2026 ("Re-measurement in a disposable copy", at the end).**
| Bug | Where | Caught by |
|---|---|---|
| header member order changed in the code only (url before nonce) | `sign/src/lib.rt` `header` | proof (`header` goal `returns`); `tests/sign.py` (all 96 bodies) |
| kid written without escaping | `sign/src/lib.rt` `header` | proof (`header` goal `returns`); `tests/sign.py` (18 bodies) |
| payload encoded with the standard alphabet | `sign/src/lib.rt` `sign_jws` | proof (`sign_jws` goals `failed`, `signed`); `tests/sign.py` (51 bodies) |

**The read-back clause (F's gap, 20 Dec 21:10 UTC, `fa628ed`).** `sign_jws`'s `signed` clause
now also gives `length s ≡ 3309`, `small s ≡ true`, `Jws.signing_input b ≡ msg.jws P Q` and
`Jws.sig b ≡ s`, so a consumer reads the signed message and signature back from the body through
the verifier's twin without further hypotheses. Proved from the signature's array type
(`to_bytes`: length 3,309, bytes) and the twin lemmas `bytes-small` and `read-back`
(`sign/lemmas/RoundTrip.antt`, both key forms). Plants (exact, `tests/mutations_sign.py N DIR`, in a
disposable worktree, each refused by the proof — `sign_jws-returns-clause-signed` no longer
type-checks):

| Bug | Where | Caught by |
|---|---|---|
| `slen`: the clause claims a 3,308-byte signature | `sign_jws`'s contract | proof (`length … ≡ 3309` given, `≡ 3308` expected) |
| `ssig`: the clause claims the body's JWS signature is `encode_url s` | the same | proof |
| `sinput`: the clause claims the signing input with P and Q swapped | the same | proof |

No code-only plant can falsify just the new conjuncts: `s` is the wrapper's `Sig65` and the body
equation already fixes the body; the conjuncts are consequences that F can now use directly.

None was caught by neither.

## JWS conformance and interop (tests only)

`tests/jws.py`, `tests/interop.py` and `tests/protocol.py` are tests, not proofs: they check the
driver's `jwsverify`, `jwsnonce`, `jwssign`, `jwssignraw`, `i1verifyjws` and its line protocol
against references written in Python. Every command is mandatory (a missing one or any driver
failure fails the test; nothing is skipped), and each section must complete its expected number
of checks.

**What ran.** Test scripts at cc7b29d. Driver: `tools/b build //cli:josecli` at 19:51 UTC on 20
December 2026, on a working tree clean at 2ed13d7 (Bazel reported the binary up to date),
`bazel-bin/cli/josecli` SHA-256 `abaf3354dfdf47d37b1a55389eb65e686043117899c0479b22740a1542c90fd4`. That is the same driver as the lead's build at HEAD 6150077, which differs from 2ed13d7 only in `docs/REVIEWS.md`.
Both seeds of `jws.py` ran on that same binary and those same scripts, seed 2 by
`python3 -I tests/jws.py 2` (the seed argument is in the committed script since a68b44c). All
pass:

| Test | What | Result |
|---|---|---|
| `jws.py 1`, `jws.py 2` | 305 written cases: every refusal row of `jwsverify` and every adjacent pair (the earlier row wins); both sides of every bound (body 32,768; protected 4,096 bytes / 5,462 characters; payload 12,288 bytes; signature 3,309 bytes; pub 1,952 bytes; url 256 bytes; FILL 255/256); duplicates literal and after unescaping; jwk+kid and neither; extra members; alg variants; wrong urls; MODE mismatches; unknown kid; POST-as-GET against `{}`; escaped base64url characters; the re-serialization check (header whitespace and member order); one-bit signature changes. 154 of the 305 are the other written cases repeated at FILL 256. Then 600 random mutants per seed (300 of bodies, 300 of re-signed headers). `jwsnonce` runs on every case's body. Expected answers come from `tests/jwslib.py`'s reference (the refusal order of PLAN §3.4, its own JSON-subset parser, signatures checked by OpenSSL). The reference agrees with the row written for every case, and its parser agrees with the driver's `json` on every body and header | seed 1: 905 cases, 3,764 checks; seed 2: 905 cases, 3,744 checks; 0 failures |
| `interop.py` | OpenSSL 3.5.5 ML-DSA-65 both ways, over the exact ASCII P.Q. (a) 30 `jwssign` bodies (three keys, jwk and kid forms, payloads of 0, 2, 59, 1,000 and 12,288 bytes) taken apart by Python's `json` and `base64`, and verified by OpenSSL with the SPKI built from `jwskey`. 15 `jwssignraw` signatures verified the same way. (b) 30 OpenSSL signatures accepted by `jwsverify` with the header's values, and by `i1verifyjws`. (c) The round trip: each of the 30 `jwssign` bodies, unchanged, through `jwsverify` with its form's route and lookup, at FILL 0 and 255; the answer must be exactly `ok` with the signed key or kid, nonce, url and payload. The other MODE gives `wrongform`, another url `wrongurl`. A changed message is refused in each direction | 75 signatures, 30 round trips, 520 checks, 0 failures |
| `protocol.py` | 146 malformed requests (unknown commands, spacing, for every command one field too few and too many, odd-length and non-hex hex, wrong key and signature sizes, FILL 257 and other bad FILLs, bad MODE and KEYFORM, bad lookups), each answered by exit 2 after the line before; 5 non-UTF-8 lines, each answered by exit 1 after the line before; 21 well-formed groups (empty lines, hex case, `-`, no final newline, empty input, FILL 0 and 256, lookups `- -` and an empty kid) | 0 failures |

(c) is the executable check of the signing round trip (`sign/lemmas/RoundTrip.antt`). As run
above it compared what `jwsverify` returns (header values and payload), not the components and
signature themselves.

**Since 21 December 2026** (`218adf9`; josecli SHA-256
`c9e9eea5cdf914c2585e9475aafa1306474adb3254e626e4418731e624c19f60`), (c) also checks the full
`Checked` equation on the executable: for each of the 30 `jwssign` bodies, the body's P must be
the canonical header for the signed nonce, url and key, and Q the base64url of the payload, and
the driver's new `jwscheck` (jose_jws::check, through the new accessors of `Checked`) must print
exactly ((nonce, url, key), payload, P, Q, s), with s the 3,309 bytes OpenSSL verified in (a):
60 more checks, so 581 in all, 0 failures. `protocol.py` covers `jwscheck` and `obj` too (161
malformed requests, 5 non-UTF-8 lines, 24 well-formed groups, 0 failures), and `jws.py` gives
the same counts as above for both seeds.

Which written cases target the plan's planted bugs:
- M1 (re-serialized header): "whitespace header with the canonical header's signature", "reordered header …", and the ok cases of headers with whitespace or another member order.
- M2 (url check skipped): the seven `wrongurl` cases.
- M3 (jwk and kid both accepted): "header with jwk and kid", in both MODEs.
- M4 (duplicate overwritten): the duplicate cases.
- M7 (`Ok` without the entry): every `badsig` case, whose answer must be `badsig` with LOGLEN FILL + 1.

## JWS

### Twin lemmas and known answers (worker B)

| Claim | Statement | Status |
|---|---|---|
| The nonce F reads is the accepted one | `check-nonce : check b ≡ Ok c → protected_nonce b ≡ Nonce c.0.0` (`jws/lemmas/Nonce.antt`; Astra plan review finding 3, C-R2 finding 1) | **Proved** |
| Unreadable exactly when no nonce | `unreadable-unparseable : (check b ≡ Err Unreadable) ↔ (protected_nonce b ≡ Unparseable)` | **Proved** |
| The decision after decoding | 47 KATs by `refl` (`jws/lemmas/Kats.antt`, generated by `jws/tools/kats.py`): `alg_ok`, `akp`, `jwk_ok`, `key_ref`, `header_of` (count, url 256 and 257 bytes), `body_of`, `resolve` (wrong url, wrong form both ways, unknown kid). The positive `akp` and `body_of` answers decode RFC 9964's real 1,952-byte key and 3,309-byte signature in the kernel, within the step limit. | **Proved** |

### Planted bugs (jose_jws)

**Historical: this first campaign was run in place in the shared checkout, before the disposable-copy
rule was enforced here; every bug below was re-measured in a disposable copy on 20 December 2026
("Re-measurement in a disposable copy", at the end), with the same outcomes unless noted there.**

Each was applied in place under the marker `PLANTING.B` (`tests/mutations_jws.py NAME`, exact
patches against `jws/src/lib.rt`, or the twin where noted), checked with
`tools/b build //jws:jose_jws`, and reverted with `git checkout -- jws/src jws/specs/Jws.antt`.
Each was also built, under the marker, into an untracked copy of `cli/` whose rule has
`proved = False` (never committed), on which `tests/jws.py` (3,579 checks) and
`tests/interop.py` (297 checks) were run; the failure counts are theirs. Every plant is refused
by the proof; three (M3, M8d and the twin `priv` plant) are invisible to the tests, for the reasons
given. From C-R3 on, plants are applied only to a disposable copy (`tests/mutations_jws.py N DIR`
refuses the shared checkout); M3b below was measured that way.

| Bug | Where | Caught by |
|---|---|---|
| **Mandatory (M1)** the signature checked over a re-serialized header: P′ = base64url of the canonical header JSON (jose_sign's form: `alg`, `nonce`, `url`, `jwk`/`kid`, minimal escaping) rebuilt from the parsed header, in place of the received `protected` string. Written inline, since jose_sign now depends on jose_jws. | `verify_jws` | proof (`verify_jws` goal `returns-then-not-ok-clause-bad`: the entry is not over `signing_input body`); `tests/jws.py` (7 failures: five false refusals — headers with whitespace or another member order, the jwk's members in another order, an escaped `alg`, the 4,096-byte header, each signed over its own bytes, now `badsig` — and two false acceptances, where a signature over the canonical header is now accepted for a header with other bytes). `tests/interop.py`: 0 (its headers are canonical). |
| **Mandatory (M2)** the url check skipped | `resolve` | proof (`resolve` goal `returns`); `tests/jws.py` (32 failures). interop: 0. |
| **Mandatory (M3)** `kid` and `jwk` both accepted (the `kid` check in `key_ref` removed) | `key_ref` | proof (`key_ref` goal `returns`). **Not the tests**, and no body can show it: `header_of` also requires exactly four members, three of them `alg`, `nonce` and `url`, so a header with both `jwk` and `kid` is refused as `malformed` by the count. The proof catches it because `key_ref`'s own contract is the twin's. |
| **Mandatory (M3b)** `kid` and `jwk` both accepted, **reaching acceptance**: M3 plus `header_of`'s count relaxed to admit exactly the five-member header with both `jwk` and `kid` (C-R3's blocking finding) | `key_ref`, `header_of` | proof (`key_ref` goal `returns`, line 347: `key_ref` no longer computes the twin; `header_of` still proves, since it rests on `key_ref`'s contract, which refuses both forms); `tests/jws.py` (4 failures: the both-form cases at `tests/jws.py` 219–220, at FILL 0 and 256 — MODE `jwk` answers `ok jwk …` / `logfull` instead of `malformed`, MODE `kid` answers `wrongform` instead of `malformed`). Measured in a disposable worktree (`../rattle-jose-plant`, removed), its output base expunged; the driver built there with `proved = False` only. |
| **Mandatory (M7)** `Ok` without its `ok` entry: the wrapper's verdict ignored | `verify_jws` | proof (the hand answer for clause `ok` no longer type-checks: no `if-not-ok` fact); `tests/jws.py` (54); `tests/interop.py` (30) |
| **Mandatory (M8a)** an entry for a different message: P ‖ `.` with an empty payload | `verify_jws` | proof (`returns-then-not-ok-clause-bad`); `tests/jws.py` (24); `tests/interop.py` (24) |
| **Mandatory (M8b)** an entry for a different key: the zero key | `verify_jws` | proof (as M8a); `tests/jws.py` (24); `tests/interop.py` (30) |
| **Mandatory (M8c)** an entry for a different signature: the zero signature | `verify_jws` | proof (as M8a); `tests/jws.py` (24); `tests/interop.py` (30) |
| **Mandatory (M8d)** an entry for a different purpose: `sig::verify_csr_sig` (CsrSelf) over the same bytes P ‖ `.` ‖ Q | `verify_jws` | proof (the `ok` answer: no `verify_jws-ok` fact; and `returns-then-not-ok-clause-bad`: the entry's purpose is CsrSelf). **Not the tests**: the verdict on the same key, message and signature is the same, and only the log entry's purpose differs, which the driver does not print. |
| **Mandatory (M9)** an entry index from before the call (`entry: 0`) | `verify_jws` | proof (clause `ok`: `j.2 ≡ length log.old.entries`); `tests/jws.py` (1: the `ok` at FILL > 0 prints ENTRY 0). interop: 0 (FILL 0). |
| the LogFull check removed (a full log is reported as BadSignature: the wrapper refuses to append and answers false) | `verify_jws` | proof (`returns-then-not-ok-clause-bad`: no entry was appended); `tests/jws.py` (33: FILL 256). interop: 0. |
| twin: `priv` admitted in `akp` (four members counted), the code unchanged | `jws/specs/Jws.antt` `akp` | proof (`akp` goals `returns-then-len-ne3`, `returns`: the code no longer computes the twin) and the twin's KATs (`jws/lemmas/Kats.antt`: `kat-akp-real`, `kat-akp-priv-full`, `kat-jwk-ok-real`, `kat-jwk-ok-priv`, `kat-key-ref-jwk`, …), re-planted after the KATs landed. Not the tests (the code is unchanged). |
| R6 and R7 in the wrong order in the code (a bad `jwk` refused before a bad `alg`) | `check` | proof (`check` goal `returns-then-not-jwk_ok`); `tests/jws.py` (2: the adjacent-pair cases for rows 6 and 7). interop: 0. |

Not plantable in C's code: a verification recorded in **another operation's log** (Astra's
cross-operation variant). `verify_jws` takes the operation's `&mut CryptoLog` and has no
`LogIds`, so it cannot open or reach another log; that the log passed is the current
operation's own is F's obligation (INTERFACES.md I1, O2 at the wrapper's caller), not a gap
here.

## Re-measurement in a disposable copy (final review finding 3)

On 20 December 2026 (22:24–23:11 UTC) every plant of the in-place campaigns above was applied again,
by the shared checkout's `tests/mutations_*.py N ../rattle-jose-plant`, to a disposable worktree at
`30a5978` (never to this checkout), by `tests/replant.py`: the crate built with its proofs
(`tools/b build`), then, for a bug in the code, the driver built in the copy with `proved = False` on
cli's rule (in the copy only) and the area's tests run on it. The copy and its output base were
removed afterwards. The raw results, one JSON line per bug, are in
[plants-remeasured.jsonl](plants-remeasured.jsonl). **Every bug fails the proof build.** Test counts
are against the suites as they now stand (`tests/jws.py` 3,764 checks; `tests/interop.py` 520 checks,
including the sign→verify round trips added after the first campaign), so some differ from the
first campaign's.

| Script | Bug | Proof build | Tests (failures) |
|---|---|---|---|
| json | M4 | fails | json.py 329 |
| json | M4b | fails: `seen_has` goal left open | json.py 329 |
| json | depth | fails: `parse` goal left open | json.py 27 |
| json | surrogate | fails: `after_u` goal left open | json.py 6 |
| json | overlong | fails: `width` goal left open | json.py 4 |
| json | number | fails: `scalar` goal left open | json.py 7 |
| json | trailing | fails: `parse` goal left open | json.py 227 |
| json | twin-duplicate | fails: a known answer or a stated equation no longer checks | — (twin only; the code is unchanged) |
| json | twin-depth | fails: a known answer or a stated equation no longer checks | — (twin only; the code is unchanged) |
| obj | flat-any | fails: `flat` goal left open | jws.py 0 — **no test sees it** (until `tests/obj.py`, 21 Dec: below) |
| obj | trailing | fails: `object` goal left open | jws.py 0 — **no test sees it** (until `tests/obj.py`, 21 Dec: below) |
| obj | lookup-next | fails: `lookup` goal left open | jws.py 1598 |
| obj | twin-flat | fails: a known answer or a stated equation no longer checks | — (twin only; the code is unchanged) |
| b64 | M5 | fails: `take2` goal left open | b64.py 516, pem.py 0 |
| b64 | U1 | fails: `decode_url` goal left open | b64.py 171, pem.py 0 |
| b64 | U2 | fails: `val` goal left open | b64.py 90, pem.py 0 |
| b64 | T1 | fails: a known answer or a stated equation no longer checks | b64.py 13622, pem.py 1355 |
| b64 | T2 | fails: a known answer or a stated equation no longer checks | b64.py 506, pem.py 0 |
| b64 | P1 | fails: `decode_chain` goal left open | b64.py 0, pem.py 4 |
| b64 | P2 | fails: `push_lines` goal left open | b64.py 0, pem.py 1346 |
| b64 | P3 | fails: `decode_chain` goal left open | b64.py 0, pem.py 14 |
| b64 | P4 | fails: a known answer or a stated equation no longer checks | b64.py 0, pem.py 14 |
| thumb | K1 | fails: a known answer or a stated equation no longer checks | thumbprint.py 77 |
| thumb | K1c | fails: `thumbprint_input` goal left open | thumbprint.py 77 |
| thumb | K2 | fails: `thumbprint_input` goal left open | thumbprint.py 77 |
| thumb | K3 | fails: `thumbprint_b64` goal left open | thumbprint.py 77 |
| thumb | K4 | fails: `key_authorization` goal left open | thumbprint.py 10 |
| jws | M1 | fails: the hand answer for `verify_jws`'s clause no longer proves | jws.py 7, interop.py 0 |
| jws | M2 | fails: `resolve` goal left open | jws.py 32, interop.py 30 |
| jws | M3 | fails: `key_ref` goal left open | jws.py 0, interop.py 0 — **no test sees it** |
| jws | M7 | fails: the hand answer no longer type-checks (a fact it uses is gone) | jws.py 54, interop.py 30 |
| jws | M8a | fails: the hand answer for `verify_jws`'s clause no longer proves | jws.py 24, interop.py 72 |
| jws | M8b | fails: the hand answer for `verify_jws`'s clause no longer proves | jws.py 24, interop.py 90 |
| jws | M8c | fails: the hand answer for `verify_jws`'s clause no longer proves | jws.py 24, interop.py 90 |
| jws | M8d | fails: the hand answer no longer type-checks (a fact it uses is gone) | jws.py 0, interop.py 0 — **no test sees it** |
| jws | M9 | fails: the hand answer for `verify_jws`'s clause no longer proves | jws.py 1, interop.py 30 |
| jws | LF | fails: `verify_jws` goal left open | jws.py 37, interop.py 0 |
| jws | PRIV | fails | — (twin only; the code is unchanged) |
| jws | R67 | fails: `check` goal left open | jws.py 2, interop.py 0 |
| sign | order | fails: `header` goal left open | sign.py 96 |
| sign | kid | fails: `header` goal left open | sign.py 18 |
| sign | std | fails: the hand answer no longer type-checks (a fact it uses is gone) | sign.py 51 |

No bug is caught by neither. Invisible to every test, as before: jws M3 (masked by `header_of`'s count;
M3b, measured in a disposable copy, reaches acceptance and is caught), M8d (the purpose is not printed),
the twin-only plants, and obj `flat-any` and `trailing` (the verifier's corpus cannot reach them;
`tests/obj.py` has seen both since 21 December, below).
New since the first campaign: obj `lookup-next` now also fails 1,598 jws.py checks, and the interop
round trips catch M2 and M9.

## Re-measurement of 21 December 2026

The plants that the new tests can reach, and the new accessor's own plant, applied by the shared
checkout's `tests/mutations_obj.py` and `mutations_jws.py` to a disposable worktree at `218adf9`
by `tests/replant.py` (each Bazel command through the CPU lock), with the driver built there
without proofs for the tests; the copy and its output base were removed afterwards. Raw results:
[plants-remeasured-2026-12-21.jsonl](plants-remeasured-2026-12-21.jsonl).

| Script | Bug | Proof build | Tests (failures) |
|---|---|---|---|
| obj | flat-any | fails: `flat` goal `loop-j-preserved` left open | obj.py 155, jws.py 0 |
| obj | trailing | fails: `object` goal `returns-then-i-len-2` left open | obj.py 566, jws.py 0 |
| jws | M8d | fails: the hand answer for `verify_jws` no longer type-checks (no `verify_jws-ok` fact), and goal `returns-then-not-ok-clause-bad` is left open | jws.py 0, interop.py 0 — **still no test sees it** |
| jws | CHK: `Checked::payload_text` answers the `protected` string | fails: `impl-Checked-payload_text` goal `returns` left open | jws.py 0, interop.py 30 (each `jwscheck` round trip) |

`flat-any` and `trailing` are now seen by `tests/obj.py`. M8d is not, and cannot be from this
repository at the pinned shared crate: the plant changes only the purpose of the log entry that
`verify_jws` appends, the verdict being the same, and a `CryptoLog` exposes only `id()` and
`len()`, so no program outside rattle-http's `shared/` can read an entry's purpose. Making M8d
visible to a test needs a public accessor there (for example `CryptoLog::purpose(i) ->
Option<Purpose>` with a contract over `entries`) and a new `rattle_http_shared` pin; until then
the proof alone refuses it. Invisible to every test, then: jws M3 (masked by `header_of`'s count;
M3b reaches acceptance and is caught), M8d, and the twin-only plants.
