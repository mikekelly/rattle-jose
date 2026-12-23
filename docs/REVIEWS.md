# Reviews

The claims table that these records call the README's is now in [CLAIMS.md](CLAIMS.md). The
`sha256` branch and worktree of rattle-sha2 that they name has since landed on its `main`
(`917a2f2`). The reviewers' logs are not published; verdicts are quoted here.

## CR-12 acknowledgement, 23 December 2026

[CR-12](https://github.com/mikekelly/rattle-http/blob/6b7bcae4c8873e528cd5d47a7abdfc00258e6f09/docs/WORKSTREAMS.md)
updates the evidence for H-SHA256. At the `917a2f2` pin, `sha2::sha256` is total and
computes its twin on inputs of at most 2^61 − 1 bytes. The twin's agreement with FIPS 180-4
is reviewed. [`thumbprint`](../thumb/src/lib.rt) already calls that one-shot function on
the canonical input for the ML-DSA-65 public key and discharges the length precondition.
The [thumbprint claim](CLAIMS.md) and implementation are unchanged.

## C-R1: Astra 6.3 (high), plan review of rattle-jose (workstream C)

**What was reviewed.** `rattle-jose@7673a04`, `docs/PLAN.md` revision 1, against rattle-http at
`6b82fbb`, the shared crate, rattle-sha2 and the RFCs. **The run:**
read-only `codex exec` per CONVENTIONS.md, launched 17:42 UTC (its question, event log and
verdict are not published). Astra made no changes; it
recomputed the three RFC 9964 thumbprints independently (they match).

**Verdict:** "Revise": the core design sound (original signing input, AKP, canonical base64,
exact log-append equations); findings 1–8 blocking. **Disposition:** PLAN.md revision 2
(`b89e15c`), and the code as built.

| # | Finding | Disposition |
|---|---|---|
| 1 | Missing or non-string `alg` has the wrong priority | **Fixed.** R6 requires exactly the string `ML-DSA-65`; anything else is `BadSignatureAlgorithm`, before R7 (twin `alg_ok`; tests/jws.py cases for absent, `null`, `ES256`, lower case, and with a bad `jwk`). |
| 2 | R8′ changes the frozen order | **Fixed.** The key-form check is R10a, after `WrongUrl`, before account lookup (twin `resolve`). C-CR2 now asks only that ACME.md row 10 name the refusal. Tests: valid `jwk` on a `kid` route with a wrong url → `wrongurl`; `kid` on the `jwk` route, known and unknown. |
| 3 | R4 and nonce extraction not formally connected | **Fixed.** One `read_protected`; `check` and `protected_nonce` both through it; R4's refusal is its own name `Unreadable`; twin lemmas in `jws/lemmas/Nonce.antt` (worker B). Outer defects that the JSON subset refuses make the body unreadable: C-note for F (WORKSTREAMS.md). Tests check `jwsnonce` on every case. |
| 4 | Size contract incomplete | **Fixed.** Body ≤ 32,768 in R4; `url` ≤ 256 in R8 (before R9); F validates the nonce form at row 5 (noted). Boundaries on both sides in tests/jws.py. |
| 5 | Contract scoping and totality | **Fixed.** As built (PLAN §4′): `Some (…)` for `decode`, scoped quantifiers, explicit `signing_input body`/`sig body`, a separate `LogFull` clause with the log unchanged, the incoming-body equality in the postcondition; stated for calls that return (`#[partial]`, like the I1 wrapper). |
| 6 | F-side refinement of log and lookup | **Recorded** as F obligations (PLAN §5′, handoff, C-note). C's exact-append equation is kept. |
| 7 | The RFC 9964 JWS cannot pass the profile verifier | **Fixed.** M1 split: the published JWS verifies through the I1 wrapper on its exact components (`i1verifyjws`); `jwsverify` refuses it as `malformed`; profile-conforming JWSs verify (tests/rfc9964.py, tests/jws.py). No permissive mode. |
| 8 | Thumbprint API is ML-DSA-65 only; zero seed not injectable | **Fixed.** hashlib recomputation for all three kids; driver comparison for ML-DSA-65 (tests/thumbprint.py); the zero-seed assertion dropped. |
| 9 | Signing-input wording; escaped representations | **Fixed.** Wording corrected (ASCII of the extracted string values). Tests: an outer `\u` escape still verifies; a header with other whitespace or order verifies only with a signature over its own bytes. |
| 10 | Closed member sets vs general JOSE | **Recorded** in SPEC-REVIEW as profile restrictions; D-J1 approved by CR-7. The 1,952-byte check is described as encoding validity, not provenance. |
| 11 | JSON depth, node counting, fuel | **Fixed** by worker J's twin: depth and value counting as Astra defined; recursion by depth with fuel proved adequate; the duplicate KAT is `{"a":"","a":""}`. |
| 12 | base64/PEM theorem domains; two-certificate chain | **Fixed/recorded.** Exactness carries the byte hypothesis; decoding is proved to give bytes; the two-certificate check is F's (handoff). |
| 13 | SHA-256 bound through the implementation | **Fixed** by worker S: usize lengths, the bit length proved, the bound a `requires` discharged by every caller; the 163-byte LongMsg vector used; ACVP SHA2-256 fetched with provenance; README's "no precondition" sentence updated. |
| 14 | Signing contract incomplete | **Fixed** by worker J (`jose_sign`): the key's public bytes in the twin; refused, full-log, primitive-error and success equations; the round trip is a stretch target. |
| 15 | Boundary, precedence and mutation evidence | **Fixed** (tests/jws.py: every row, adjacent pairs, both sides of each bound) and plants (tests/mutations_jws.py). The cross-operation log plant is F's (C has no `LogIds`). |
| 16 | C-CR1 scope | **Fixed** as proposed: after the verdict, before the signature, log unchanged. |
| 17 | OpenSSL interop details | **Fixed** (tests/interop.py: exact `P.Q`, no digest, no context, independent extraction, one negative each way). |
| 18 | Reorder around P7 | **Done**: `verify_jws` was proved first among the JOSE crates' consumers of the codecs; `jose_jws` has no SHA-256, PEM or signing dependency. |

## C-R2: Astra 6.3 (high), conformance review of rattle-jose and rattle-sha2 `sha256`

**What was reviewed.** A clean snapshot of `rattle-jose@6edd051` and rattle-sha2 branch `sha256`
at `bdeba18`, against rattle-http's frozen documents. **The run:**
read-only, launched 19:40 UTC (its question, event log and verdict are not published). Astra ran the SHA-2 executable's tests itself
(CAVP 1,835, ACVP 4,777, differential 16,000, RFC 4231 14, Wycheproof 348, all pass), recomputed the
RFC 9964 thumbprints and checked the RFC's ML-DSA-65 signing input with OpenSSL.

**Verdict:** "Does not conform" at `6edd051`: three blocking gaps, two of them evidence that was
claimed but not yet committed at that revision (the nonce lemmas and the JWS plants were in
progress), one semantic (R4's scope). The verification itself: "the essential successful-return
implication is sound … no unconstrained existential witness, vacuous success clause,
substitution of another body, or reuse of an earlier successful entry. O1 and O2 above the
wrapper are adequately expressed for returning calls" (note 12). SHA-256 "meets the substantive
extension requirements" (note 14). **Disposition** below; the final revision is in
docs/HANDOFF.md.

| # | Finding | Disposition |
|---|---|---|
| 1 | Nonce theorems absent | **Fixed** (`e9db11e`, worker B): `check-nonce`, `unreadable-unparseable` in `jws/lemmas/Nonce.antt`, proved, registered, in PROOFS. |
| 2 | JWS mutation evidence missing | **Fixed** (`b7d2638`, `0f0e4d9`, worker B): twelve exact plants in `tests/mutations_jws.py` (M1, M2, M3, M7, M8a–d, M9, LogFull, twin `priv`, R6/R7 order), each refused by the proof; test outcomes recorded, including the three that no test can show (M3, M8d, the twin `priv` plant) and why; M1's seven test failures are five false refusals and two false acceptances (C-R3). |
| 3 | R4 identifies the nonce only for bodies inside the JSON subset | **Proposed as C-CR4** (rattle-http `0da3bdb`): states exactly when the protected header and nonce are identified (the whole body a document of the subset with a `protected` string … ), why (one parser for verdict and nonce, ambiguity of duplicates, a nonce left unconsumed stays single-use), and F's integration cases. Approved as built by CR-7 (rattle-http `757b1c9`); the code needed no change. |
| 4 | Capacity equivalence only implicit | **Fixed** (`81073a3`): new `capacity` clause (`Passed V → full → LogFull`) and `length log.old.entries < LOG_LIMIT` in the `ok` and `bad` clauses. |
| 5 | Frozen `JwsVerified` representation | **Fixed** (`81073a3`): twin lemmas `verdict-parts`, `check-accepts` (`Accepts body`), `check-alg` (the received `alg`), `resolve-key` (the selected key) in `jws/lemmas/Accepts.antt`; the C-note explains how F keeps the body witness (rattle-http `0da3bdb`). |
| 6 | JWS KATs absent | **Fixed** (`0091183`, worker B): 47 `refl` KATs on the decision after decoding, including a positive AKP key and signature from RFC 9964's figures. |
| 7 | Signing round trip overstated as tested | **Fixed**: the round trip is now **proved** (`76ce998`, worker J: `check-jwk`, `check-kid`, `read-back-*`), and worker S's tests feed real `jwssign` bodies into `jwsverify` (`cc7b29d`). |
| 8 | Tests can silently become partial | **Fixed** by worker S: missing commands fatal, expected counts, all cases at both fills, `tests/protocol.py` added (`cc7b29d`). |
| 9 | Random interop key mistaken for JSON | **Fixed** by worker S (`jwslib.header` takes raw keys and serialized JWKs separately). |
| 10 | C-CR3 understates the RFC rules | **Fixed** (rattle-http `0da3bdb`): the RFCs *require* ignoring; D-J1, with the serialization, header and key rules cited, frozen by CR-7. |
| 11 | Claims-table qualifications | **Fixed** (`86d7fd5`, `59a02e9`): the Reviewed row names this review; the signing row names O1, O2, H-WRAP-SIGN, H-MLDSA-SIGN; the driver row carries the backend theorem's qualification; `decode_url-bytes`, `decode_std-bytes`, `decode_chain-bytes` added (worker B); seed revisions recorded (worker S); SHA-2's non-status rows moved to "What is not claimed" (worker S, branch `sha256`). |
| 12 | Original-byte verification sound | Noted; preserved by findings 4 and 5. F's obligations stand (C-note). |
| 13 | Codecs conform; `lookup` gives the value, not provably the first index | **Fixed** (`2ed13d7`, worker J): `lookup`/`lookup_text` gain `first` and `none` clauses (the first member with the name; None exactly when no member has it). |
| 14 | SHA-256 conforms | Noted; the C-note asks to promote H-SHA256 for the bounded one-shot contract. |
| 15 | Interop and proposals appropriate | Noted; C-CR1 and C-CR2 approved by CR-7. |

**Not re-reviewed:** the fixes have no second Astra pass unless HANDOFF records one.

## CR-7: the orchestrator approves C-CR1–C-CR4 (rattle-http `757b1c9`)

C-CR1 (`JwsError::LogFull` → `500 serverInternal`, in INTERFACES "C's result"), C-CR2 (ACME.md row
10 names the key-form refusal), C-CR3 (deviation D-J1 for the closed JOSE member sets; PROFILE now
has 27 identifiers) and C-CR4 (ACME.md row 4: the protected header and nonce are identified
exactly when the body is a document of the bounded JSON subset with a `protected` string, …) are
approved as built. C's code implements each as proposed; no change was needed. This settles C-R2
finding 3 and finding 10. C-R3, the narrow re-review on rattle-jose `cae79a7` and rattle-sha2
`sha256` `cd39a31`, is run by the orchestrator.

## C-R3: Astra 6.3 (high), narrow re-review (run by the orchestrator)

**What was reviewed.** rattle-jose `cae79a7` and rattle-sha2 `sha256` `cd39a31`, scoped to C-R2's
blockers and fixes (the run's log is not published).
The orchestrator also rebuilt from clean clones: josecli at `cae79a7` is `abaf3354…` with every
suite passing; sha2cli at `cd39a31` is `80a9a930…` with CAVP, ACVP, differential and protocol
passing.

**Verdict:** "Conforms with changes": the nonce and CR-7 blockers resolved, the verification
guarantees preserved, no regression or weakened contract after `6edd051`; one blocking change.

| Finding | Disposition |
|---|---|
| **Blocking: M3 never reaches acceptance** (`header_of`'s count of four masks it) | **Fixed.** M3 kept; **M3b** added (`fb32517`): `key_ref`'s check removed and `header_of` admitting exactly the five-member header with both `jwk` and `kid`. Measured in a disposable worktree (`../rattle-jose-plant`, removed; its output base expunged): refused by the proof (`key_ref` goal `returns`, line 347; `header_of` still proves, as it rests on `key_ref`'s contract) and by `tests/jws.py` (4 failures: the both-form cases at lines 219–220, at FILL 0 and 256 — MODE `jwk` accepted as `ok jwk`, MODE `kid` `wrongform`). `tests/mutations_jws.py` now takes a disposable directory and refuses the shared checkout. Recorded in PROOFS (`890a3e6`). |
| Overclaim: README's `jwk-extra` row | **Fixed** (`890a3e6`): the premises restored (R4 read, `alg_ok`, a flat `jwk`); R6 wins when both defects are present. |
| Mutation bookkeeping | **Fixed** (`890a3e6`): three test-invisible plants (M3, M8d, twin `priv`); M1's seven failures are five false refusals and two false acceptances. |
| Evidence synchronisation | **Fixed** (`890a3e6`): 905 cases and 75 signatures; `protocol` and seed 2 in the reproduction commands (README, HANDOFF); the pending-approval text replaced by CR-7; D-J1 described as the frozen deviation (README, SPEC-REVIEW). |
| KAT coverage | **Fixed** (`ff76859`): 17 direct known answers on whole bodies in `jws/lemmas/DirectKats.antt` — `check`, `decode`, `signing_input`, `sig` and `protected_nonce` of a real driver-signed body, and short bodies' R4/R6/R8 answers and nonce classes — each by `refl`; two wrong expectations were checked to be refused (in a disposable copy). The README round-trip row now states the executable check's narrower scope. |

The driver is unchanged by these commits (josecli `abaf3354…`, rebuilt at `ff76859`); the suites'
results stand. Both output bases are left for the orchestrator.

## Final programme review (CR-9): C's findings 3, 4, 11 and 14

**What was reviewed.** The programme's final library review (Astra 6.3 high; its verdict file is not
published); C's findings are 3, 4, 11 and
14, ruled on by the orchestrator as CR-9.

| # | Finding | Disposition |
|---|---|---|
| 3 (blocking) | The early plant campaigns edited the shared checkouts in place | **Fixed.** Every mutation script in rattle-jose (`bb21037`) and rattle-sha2 `sha256` (`bf19bfa`) writes only to a disposable copy and refuses the shared checkout. All 42 affected jose plants (`dd30bef`, by `tests/replant.py` at `30a5978`) and all 8 SHA-256 plants (rattle-sha2 `917a2f2`, by `tests/replant256.py` at `1c948a0`) were re-measured in disposable worktrees: every one fails the proof build; the test outcomes are recorded. The in-place campaigns are kept, marked historical. |
| 4 (blocking) | RFC 9964 extracts lacked their BSD notice | **Fixed** (`922da2c`): `testdata/rfc9964/LICENSE.md` carries the IETF Trust copyright, the Revised BSD License and its disclaimer, and identifies the three extracts and the 19 KATs of `jws/lemmas/Kats.antt` derived from them; NOTICE and `testdata/SOURCES.md` link it. |
| 11 | README PEM row drops the byte premise | **Fixed** (`922da2c`): "for lists of byte strings `ds`", and `decode_chain-bytes` named. |
| 14 | Hard-coded tool paths; one differential seed; stale status | **Fixed**: `tools/b` uses the sibling `../rattle-http/tools/slice-lock` in both repositories (`2d831a0`, `bf19bfa`); rattle-sha2's README gives both differential seeds and reads as the main README for SHA-384/512, HMAC and SHA-256 (`917a2f2`); HANDOFF's output-base and plant text updated. |

No code in either build closure changed in this round: josecli stays `b695545c…` (`fa628ed`) and
sha2cli `80a9a930…` (`cd39a31`).

## CR-13 acknowledgement, 23 December 2026

The [updated evidence ledger](https://github.com/mikekelly/rattle-http/blob/935ce40cd5472c8e1a3879c0a9a06ccf738dc525/docs/THEOREM.md)
distinguishes CAT's root overrides from the standalone JOSE build. CAT `7a95078`
uses ML-DSA `eac8947` with total Verify against its bounded twin. The I1 bridge
still rests on review, and the `verify_jws` and `sign_jws` contracts still concern
calls that return. The JOSE pins and implementation are unchanged.
