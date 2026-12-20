# Porting notes

## JSON

No donor file is ported to `jose_json`. Verilith's `crates/json` (pin 8dd0ab8) is a
SIMD-oriented general parser with numbers; none of it was used. The twin
(`json/specs/Rfc8259.antt`) was written from RFC 8259 and RFC 3629, and the code
(`json/src/lib.rt`) from the twin: one reader per twin reader, working on indices into the
input, with the twin's string fuel and member and item counts kept as plain counters so that
each loop iteration is one unfolding of the twin. `SOURCES.md` has no JSON rows.
