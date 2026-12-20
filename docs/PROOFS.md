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
