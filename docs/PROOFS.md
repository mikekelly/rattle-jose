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
with `tools/b build //json:jose_json`, and reverted with `git checkout -- json/`.

| Bug | Where | Caught by |
|---|---|---|
| **Mandatory (M4)** a duplicate member not detected: both members kept, so a reader that collects members into a map takes the last (`seen_has` check removed) | `json/src/lib.rt` `value` | proof (`value`'s members steps no longer check: the fact `seen_has seen name ≡ false` that `member-some` needs is gone, and is false on `{"a":"","a":""}`) |
| **M4b** duplicates compared as never equal (`seen_has` answers false on a match) | `json/src/lib.rt` `seen_has` | proof (`seen_has` goal `returns-then-same`) |
| depth limit off by one (`MAX_DEPTH + 1`) | `json/src/lib.rt` `parse` | proof (`parse` goal `returns`) |
| a lone low surrogate `\uDC00` accepted (written as ED B0 80) | `json/src/lib.rt` `after_u` | proof (`after_u` goal `returns`) |
| an overlong sequence accepted (C0, C1 given width 2) | `json/src/lib.rt` `width` | proof (`width` goal `returns`) |
| a number accepted (a digit read as an empty string) | `json/src/lib.rt` `scalar` | proof (`scalar` goal `returns`) |
| trailing garbage accepted (`k <= len` for `k == len`) | `json/src/lib.rt` `parse` | proof (`parse` goal `returns`) |
| the twin's duplicate check removed | `json/specs/Rfc8259.antt` `member` | KATs `refuse-duplicate`, `refuse-duplicate-escaped`, `refuse-duplicate-not-adjacent` |
| the twin's depth limit 5 | `json/specs/Rfc8259.antt` `max_depth` | KATs `refuse-depth-5`, `refuse-depth-5-arrays` |

None was caught by neither.
