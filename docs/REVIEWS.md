# Reviews

## C-R1: Astra 6.3 (high), plan review of rattle-jose (workstream C)

**What was reviewed.** `rattle-jose@7673a04`, `docs/PLAN.md` revision 1, against rattle-http at
`6b82fbb`, the shared crate, rattle-sha2 and the RFCs. **The run:**
`/home/ubuntu/code/rattle/logs/astra-jose-plan/` (`question.md`, `events.jsonl`, `verdict.md`),
read-only `codex exec` per CONVENTIONS.md, launched 17:42 UTC. Astra made no changes; it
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
| 10 | Closed member sets vs general JOSE | **Recorded** in SPEC-REVIEW as profile restrictions; ruling requested (C-CR3). The 1,952-byte check is described as encoding validity, not provenance. |
| 11 | JSON depth, node counting, fuel | **Fixed** by worker J's twin: depth and value counting as Astra defined; recursion by depth with fuel proved adequate; the duplicate KAT is `{"a":"","a":""}`. |
| 12 | base64/PEM theorem domains; two-certificate chain | **Fixed/recorded.** Exactness carries the byte hypothesis; decoding is proved to give bytes; the two-certificate check is F's (handoff). |
| 13 | SHA-256 bound through the implementation | **Fixed** by worker S: usize lengths, the bit length proved, the bound a `requires` discharged by every caller; the 163-byte LongMsg vector used; ACVP SHA2-256 fetched with provenance; README's "no precondition" sentence updated. |
| 14 | Signing contract incomplete | **Fixed** by worker J (`jose_sign`): the key's public bytes in the twin; refused, full-log, primitive-error and success equations; the round trip is a stretch target. |
| 15 | Boundary, precedence and mutation evidence | **Fixed** (tests/jws.py: every row, adjacent pairs, both sides of each bound) and plants (tests/mutations_jws.py). The cross-operation log plant is F's (C has no `LogIds`). |
| 16 | C-CR1 scope | **Fixed** as proposed: after the verdict, before the signature, log unchanged. |
| 17 | OpenSSL interop details | **Fixed** (tests/interop.py: exact `P.Q`, no digest, no context, independent extraction, one negative each way). |
| 18 | Reorder around P7 | **Done**: `verify_jws` was proved first among the JOSE crates' consumers of the codecs; `jose_jws` has no SHA-256, PEM or signing dependency. |
