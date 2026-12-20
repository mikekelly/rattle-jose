# Porting notes

## JSON

No donor file is ported to `jose_json`. Verilith's `crates/json` (pin 8dd0ab8) is a
SIMD-oriented general parser with numbers; none of it was used. The twin
(`json/specs/Rfc8259.antt`) was written from RFC 8259 and RFC 3629, and the code
(`json/src/lib.rt`) from the twin: one reader per twin reader, working on indices into the
input, with the twin's string fuel and member and item counts kept as plain counters so that
each loop iteration is one unfolding of the twin. `SOURCES.md` has no JSON rows.

## base64

No donor file is ported to `jose_b64`, so `SOURCES.md` has no base64 rows and
`third_party/verilith/` holds no base64 file. Verilith's `crates/text/src/base64/spec.rs`
(pin 8dd0ab8; MIT OR Apache-2.0) was read, not copied: its idea of a decoder defined
structurally, the way an implementation reads, together with a lemma that it returns `Some x`
exactly for the encoding of x (`lemma_decode_iff_encode`), is the shape of `b64/specs/Rfc4648.antt`
and `b64/lemmas/Exact.antt`. The twin itself is new AnTT written from RFC 4648 (lists, recursion
three bytes or four characters at a time, one `Bool` for the alphabet), and the code
(`b64/src/lib.rt`) is new scalar Rattle written from the twin: one helper per twin piece
(`sym`, `val`, `put_quad`/`put_one`/`put_two` for `quad`/`one`/`two`, `take4`/`take2`/`take3`
for `group4`/`group2`/`group3`, `take_last` for `last_std`), and index loops over full groups.
Verilith's AVX2 kernels, tables and forgiving decoder are not used. base64-rattle (GPL) was not
read.

## PEM

No donor file is ported to `jose_pem`. The twin (`pem/specs/Rfc7468.antt`) was written from
RFC 7468 §2, §3 and §5 and rattle-http PROFILE.md ("PEM", D-P1), and the code
(`pem/src/lib.rt`) from the twin: `push_lines` is the twin's `wrap` (a column counter over the
base64 text), `parse` the twin's `parse_f` (with the same fuel, which never runs out on a text
the encoder wrote), and `decode_chain` the twin's `accept`: re-encode what was read and compare
byte for byte. `SOURCES.md` has no PEM rows.

## Thumbprint

No donor file is ported to `jose_thumb`: the twin (`thumb/specs/Thumb.antt`) is written from
RFC 7638, RFC 9964 §6 and RFC 8555 §8.1, and the code from the twin, using `jose_b64` and
rattle-sha2's `sha256`. The RFC 9964 test data are extracted, not ported (`testdata/SOURCES.md`).
