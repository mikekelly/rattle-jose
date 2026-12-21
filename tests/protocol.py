"""The josecli driver's line protocol (cli/src/main.rt and its modules), PLAN §7.

    python3 -I tests/protocol.py       # the binary: bazel-bin/cli/josecli, or $JOSECLI

- Each malformed request is sent between two well-formed ones: the driver must answer the first,
  then stop with exit status 2, answering nothing more. Malformed: an unknown command (also in
  another case, or with a prefix or suffix of a real one), an empty command, and, for every
  command of every family (b64, pem, json, thumb, sign, jws), one field too few and one too
  many, each hex field of odd length or with a digit that is not hex, and the command's own
  field rules (FILL 257, a negative, signed, empty or non-decimal FILL; a MODE other than `jwk`
  and `kid`; a lookup with a key of 1,951 or 1,953 bytes or a kid without a key; KEYFORM `kid`
  without a colon or with bad hex; keys and signatures of the wrong size; an `obj` event that is
  unknown, empty, in another case, or whose hex is of odd length or not hex), two spaces, a
  leading or trailing space, and a CR before the newline.
- A line that is not UTF-8 stops the driver with exit status 1 after it has answered the line
  before (an input error).
- Well formed: an empty line gets no answer and the driver goes on; upper- and mixed-case hex;
  `-` for no bytes; a last line without a newline; empty input; FILL 0 and 256; a lookup `- -`
  and one with an empty kid (`-` with a key).

Every case must run: the summary counts the cases of each kind, and the test fails unless all
ran.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jwslib as J  # noqa: E402

failures = []
counts = {"malformed": 0, "not utf-8": 0, "well-formed": 0}

PK = "00" * J.PUB_LEN
SIG = "00" * J.SIG_LEN
GOOD = "b64urlenc 616263"
GOOD_ANSWER = "YWJj"

# Well-formed templates, with the kind of each field after the command: h hex (or `-`),
# n a name (any bytes), d FILL, m MODE, f KEYFORM, k a 1,952-byte key, s a 3,309-byte
# signature, K a lookup kid (hex), o an `obj` event list.
TEMPLATES = [
    ("b64urlenc 616263", "h"), ("b64urldec 59574a6a", "h"), ("b64stdenc 616263", "h"), ("b64stddec 59574a6a", "h"),
    ("pemenc 3000", "h"), ("pemdec 2d", "h"),
    ("json 7b7d", "h"), ("json-write 61", "h"),
    ("thumbprint " + PK, "k"), ("keyauth 61 " + PK, "hk"), ("i1verifyjws %s 61 62 %s" % (PK, SIG), "khhs"),
    ("jwskey 0a01", "n"), ("jwssignraw 0a01 0b01 61 62", "nnhh"), ("jwssign 0a01 0b01 6e 75 jwk 7b7d", "nnhhfh"),
    ("jwsverify 0 7b7d 75 jwk - -", "dhhmKk"), ("jwsverify 3 7b7d 75 kid 6b " + PK, "dhhmKk"), ("jwsnonce 7b7d", "h"),
    ("jwscheck 7b7d", "h"), ("obj {,n:61,t:62,}", "o"),
]
BAD_EVENTS = ["{,n:6,}", "{,n:6g,}", "{,x,}", "{,,}", "{,N:61,}", "TRUE", "{,}," ]


def check(cond, what):
    if not cond:
        failures.append(what)
        if len(failures) <= 30:
            print("FAIL " + what)


def run_bytes(data):
    p = subprocess.run([J.DRIVER], input=data, capture_output=True)
    return p.returncode, p.stdout.decode(errors="replace").split("\n")


def malformed(line, why):
    counts["malformed"] += 1
    status, out = run_bytes((GOOD + "\n" + line + "\n" + GOOD + "\n").encode())
    check(status == 2 and out == [GOOD_ANSWER, ""], "%s: %r: want exit 2 after one answer, got exit %d, %r"
          % (why, line[:80], status, [o[:20] for o in out]))


def wellformed(lines, why, n_answers=None):
    counts["well-formed"] += 1
    status, out = run_bytes("".join(l + "\n" for l in lines).encode())
    n = len(lines) if n_answers is None else n_answers
    check(status == 0 and len(out) == n + 1 and out[-1] == "", "%s: want exit 0 and %d answers, got exit %d, %d"
          % (why, n, status, len(out) - 1))
    return out[:-1]


def main():
    # The templates are well formed.
    for t, _ in TEMPLATES:
        wellformed([t], "template " + t.split(" ")[0])

    # Unknown and empty commands.
    for line in ("foo 61", "B64URLENC 616263", "b64urlenc2 616263", "b64 616263", "jws 7b7d", "jwsverif 0 7b7d 75 jwk - -",
                 "jwsnonces 7b7d", " ", "  ", "-", "61", "OBJ -", "jwscheckx 7b7d"):
        malformed(line, "unknown or empty command")
    # Spacing.
    for line in ("b64urlenc  616263", " b64urlenc 616263", "b64urlenc 616263 ", "b64urlenc 616263\r", "b64urlenc\t616263"):
        malformed(line, "spacing")

    # Every template: one field too few and one too many; odd-length and non-hex hex fields.
    for t, kinds in TEMPLATES:
        f = t.split(" ")
        malformed(" ".join(f[:-1]), "%s with a field too few" % f[0])
        malformed(t + " 00", "%s with a field too many" % f[0])
        for i, k in enumerate(kinds, start=1):
            if k in "hkKs" and f[i] != "-":
                malformed(" ".join(f[:i] + [f[i] + "0"] + f[i + 1:]), "%s field %d of odd length" % (f[0], i))
                malformed(" ".join(f[:i] + ["g" + f[i][1:]] + f[i + 1:]), "%s field %d not hex" % (f[0], i))
            if k == "k":
                malformed(" ".join(f[:i] + [f[i][:-2]] + f[i + 1:]), "%s key of 1,951 bytes" % f[0])
                malformed(" ".join(f[:i] + [f[i] + "00"] + f[i + 1:]), "%s key of 1,953 bytes" % f[0])
            if k == "s":
                malformed(" ".join(f[:i] + [f[i][:-2]] + f[i + 1:]), "%s signature of 3,308 bytes" % f[0])
                malformed(" ".join(f[:i] + [f[i] + "00"] + f[i + 1:]), "%s signature of 3,310 bytes" % f[0])
            if k == "d":
                for bad in ("257", "1000", "-1", "+1", "a", "0x10", "1000000000"):
                    malformed(" ".join(f[:i] + [bad] + f[i + 1:]), "%s FILL %s" % (f[0], bad))
            if k == "m":
                for bad in ("JWK", "x", "jwkk", "-"):
                    malformed(" ".join(f[:i] + [bad] + f[i + 1:]), "%s MODE %s" % (f[0], bad))
            if k == "f":
                for bad in ("kid", "kid:", "kid:6", "kid:zz", "JWK", "x"):
                    if bad != "kid:":
                        malformed(" ".join(f[:i] + [bad] + f[i + 1:]), "%s KEYFORM %s" % (f[0], bad))
            if k == "o":
                for bad in BAD_EVENTS:
                    malformed(" ".join(f[:i] + [bad] + f[i + 1:]), "%s events %s" % (f[0], bad))
    malformed("jwsverify 0 7b7d 75 kid 6b -", "jwsverify lookup with a kid and no key")
    malformed("jwsverify 0 7b7d 75 jwk - 00", "jwsverify lookup with a 1-byte key")

    # Lines that are not UTF-8: exit 1 after the answer before.
    for bad in (b"b64urlenc \xff", b"\x80", b"json \xc3", b"\xc0\xaf", b"jwsnonce \xed\xa0\x80"):
        counts["not utf-8"] += 1
        status, out = run_bytes(GOOD.encode() + b"\n" + bad + b"\n" + GOOD.encode() + b"\n")
        check(status == 1 and out == [GOOD_ANSWER, ""], "not UTF-8 %r: want exit 1 after one answer, got exit %d, %r"
              % (bad, status, out))
    # UTF-8 that is not ASCII is merely malformed.
    malformed("b64urlenc 61é", "UTF-8 that is not hex")

    # Well-formed edge cases.
    out = wellformed(["", GOOD, "", "", "b64urlenc ABCDEF", "b64urlenc aBcDeF", "b64urlenc -"], "empty lines skipped, hex case", 4)
    check(out == [GOOD_ANSWER, "q83v", "q83v", "-"], "empty lines skipped, upper and mixed case hex, `-`: %r" % out)
    counts["well-formed"] += 1
    status, out = run_bytes(GOOD.encode())
    check(status == 0 and out == [GOOD_ANSWER, ""], "a last line without a newline: exit %d, %r" % (status, out))
    counts["well-formed"] += 1
    status, out = run_bytes(b"")
    check(status == 0 and out == [""], "empty input: exit %d, %r" % (status, out))
    out = wellformed(["jwsverify 256 7b7d 75 jwk - -", "jwsverify 0 7b7d 75 jwk - -", "jwsverify 0 7b7d 75 kid - " + PK],
                     "FILL 0 and 256, lookups")
    check(out == ["unreadable 256", "unreadable 0", "unreadable 0"], "FILL 0 and 256, lookups `- -` and an empty kid: %r" % out)
    out = wellformed(["obj -", "obj {,}", "obj {,n:,t:,}", "obj [,}", "obj {,n:6A,t:6b,}", "jwscheck -"],
                     "obj: no events, no members, empty names and strings, hex case; jwscheck of no bytes")
    check(out == ["invalid", "object", "object -=text:-", "invalid", "object 6a=text:6b", "unreadable"],
          "obj and jwscheck edge cases: %r" % out)

    expected = {"malformed": 0, "not utf-8": 5, "well-formed": len(TEMPLATES) + 5}
    # The malformed cases that must have run, counted from the lists above.
    n = 13 + 5 + 3
    for t, kinds in TEMPLATES:
        n += 2
        f = t.split(" ")
        for i, k in enumerate(kinds, start=1):
            n += 2 if (k in "hkKs" and f[i] != "-") else 0
            n += 2 if k in "ks" else 0
            n += 7 if k == "d" else 0
            n += 4 if k == "m" else 0
            n += 5 if k == "f" else 0
            n += len(BAD_EVENTS) if k == "o" else 0
    expected["malformed"] = n
    for k, v in expected.items():
        check(counts[k] == v, "ran %d %s cases, expected %d" % (counts[k], k, v))
    print("protocol: %d malformed requests (exit 2 after the answer before), %d lines that are not UTF-8 (exit 1), "
          "%d well-formed groups; %d failures" % (counts["malformed"], counts["not utf-8"], counts["well-formed"], len(failures)))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
