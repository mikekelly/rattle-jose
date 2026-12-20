"""Canonical base64 (docs/PLAN.md §3.1, §7) on the proved driver's `b64urlenc`, `b64urldec`,
`b64stdenc` and `b64stddec` (jose_b64): RFC 4648 §10's vectors; a differential test against
Python's `base64` on random bytes of every length from 0 to 3,400 (seeds 1 and 2); every byte
0-255 in every position class of a group; every last character of every final group; and both
identities (decode after encode, and encode after every accepted decode).

The reference for canonical decoding is independent of the code: a text is canonical exactly
when every character is in the alphabet, the padding is as stated, and Python's `base64`
re-encodes what it decodes to the same text.

Run: python3 -I tests/b64.py. Needs bazel-bin/cli/josecli. Exits 0 only if every check passes.
"""

import base64
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.environ.get("JOSECLI") or os.path.join(os.path.dirname(HERE), "bazel-bin", "cli", "josecli")
STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
failures = []
counts = {"checks": 0, "requests": 0}


def check(cond, what):
    counts["checks"] += 1
    if not cond:
        print("FAIL " + what)
        failures.append(what)


def hx(b):
    return b.hex() if b else "-"


def run(lines):
    """Sends the requests in one process; returns one answer per request."""
    counts["requests"] += len(lines)
    data = ("".join(l + "\n" for l in lines)).encode()
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("driver exited %d: %s" % (p.returncode, p.stderr.decode(errors="replace")[:500]))
    out = p.stdout.decode().split("\n")
    assert out[-1] == "" and len(out) == len(lines) + 1, (len(out), len(lines))
    return out[:-1]


def enc_url(x):
    return base64.urlsafe_b64encode(x).rstrip(b"=")


def enc_std(x):
    return base64.b64encode(x)


def ref_url(s):
    """The bytes of canonical unpadded base64url s, or None (independent reference)."""
    if any(c not in URL for c in s) or len(s) % 4 == 1:
        return None
    x = base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))
    return x if enc_url(x) == s else None


def ref_std(s):
    if len(s) % 4 != 0:
        return None
    body = s.rstrip(b"=")
    if len(s) - len(body) > 2 or any(c not in STD for c in body):
        return None
    try:
        x = base64.b64decode(s, validate=True)
    except Exception:
        return None
    return x if enc_std(x) == s else None


def text_out(t):
    return t.decode() if t else "-"


def dec_out(x):
    return "invalid" if x is None else hx(x)


def main():
    # RFC 4648 §10.
    vectors = [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"]
    std = [b"", b"Zg==", b"Zm8=", b"Zm9v", b"Zm9vYg==", b"Zm9vYmE=", b"Zm9vYmFy"]
    reqs = []
    for v in vectors:
        reqs += ["b64urlenc " + hx(v), "b64stdenc " + hx(v)]
    for v, s in zip(vectors, std):
        reqs += ["b64urldec " + hx(s.rstrip(b"=")), "b64stddec " + hx(s)]
    out = run(reqs)
    for k, (v, s) in enumerate(zip(vectors, std)):
        check(out[2 * k] == text_out(s.rstrip(b"=")), "RFC 4648 §10 url %r" % v)
        check(out[2 * k + 1] == text_out(s), "RFC 4648 §10 std %r" % v)
        check(out[14 + 2 * k] == hx(v), "RFC 4648 §10 url decode %r" % s)
        check(out[14 + 2 * k + 1] == hx(v), "RFC 4648 §10 std decode %r" % s)
    n_vectors = 7

    # Differential on random bytes, every length 0..3,400, seeds 1 and 2.
    n_random = 0
    for seed in (1, 2):
        rng = random.Random(seed)
        xs = [rng.randbytes(n) for n in range(0, 3401)]
        reqs = []
        for x in xs:
            reqs += ["b64urlenc " + hx(x), "b64stdenc " + hx(x),
                     "b64urldec " + hx(enc_url(x)), "b64stddec " + hx(enc_std(x))]
        out = run(reqs)
        for k, x in enumerate(xs):
            o = out[4 * k: 4 * k + 4]
            check(o[0] == text_out(enc_url(x)), "seed %d length %d: url encoding" % (seed, len(x)))
            check(o[1] == text_out(enc_std(x)), "seed %d length %d: std encoding" % (seed, len(x)))
            check(o[2] == hx(x), "seed %d length %d: url decode(encode)" % (seed, len(x)))
            check(o[3] == hx(x), "seed %d length %d: std decode(encode)" % (seed, len(x)))
            n_random += 1

    # Every byte 0-255 at every position of a group, in a full group followed by more text, in
    # the last full group, and in final groups of 2 and 3 (url) or padded groups (std).
    rng = random.Random(3)
    bases_url = [b"Zm9vYmFy" + b"QUJD", b"Zm9vYmFy", b"Zm9vYg", b"Zm9vYmE", b"QQ", b"QUI"]
    bases_std = [b"Zm9vYmFy" + b"QUJD", b"Zm9vYmFy", b"Zm9vYg==", b"Zm9vYmE=", b"QQ==", b"QUI="]
    mutants = []
    for form, bases in (("url", bases_url), ("std", bases_std)):
        for base in bases:
            for pos in range(len(base)):
                for byte in range(256):
                    s = base[:pos] + bytes([byte]) + base[pos + 1:]
                    mutants.append((form, s))
    # Insertions of every byte (length changes: 1 more than a multiple of 4, padding in the middle).
    for form, base in (("url", b"Zm9vYmFy"), ("std", b"Zm9vYmFy"), ("std", b"Zg==")):
        for pos in range(len(base) + 1):
            for byte in range(256):
                mutants.append((form, base[:pos] + bytes([byte]) + base[pos:]))
    # Short texts: every text of length 0-2 over a few characters, and padding patterns.
    chars = b"AQgw-_+/= \n\r"
    for a in chars:
        for b in chars:
            for form in ("url", "std"):
                mutants.append((form, bytes([a, b])))
                for c in chars:
                    mutants.append((form, bytes([a, b, c])))
                    mutants.append((form, bytes([a, b, c, 61])))
    for form in ("url", "std"):
        for s in [b"", b"=", b"==", b"===", b"====", b"A", b"A===", b"AA=", b"AA===", b"AAA==", b"Zg==Zm9v", b"Zm8=Zm9v"]:
            mutants.append((form, s))
    reqs = ["b64%sdec %s" % (form, hx(s)) for form, s in mutants]
    out = run(reqs)
    accepted = []
    n_refused = 0
    for (form, s), o in zip(mutants, out):
        want = ref_url(s) if form == "url" else ref_std(s)
        check(o == dec_out(want), "%s decode of %r: got %s, want %s" % (form, s, o, dec_out(want)))
        if want is None:
            n_refused += 1
        else:
            accepted.append((form, s, want))

    # Every last character of every final group: the 64 characters after a fixed prefix.
    lasts = []
    for form, prefixes in (("url", [b"Q", b"QU", b"QUJD", b"QUJDQ", b"QUJDQU", b"Zm9vYmF"]),
                           ("std", [b"Q", b"QU", b"QUJ", b"QUJDQ", b"QUJDQU", b"QUJDQUJ"])):
        alpha = URL if form == "url" else STD
        for p in prefixes:
            for c in alpha:
                s = p + bytes([c])
                if form == "std":
                    s = s + b"=" * (-len(s) % 4)
                lasts.append((form, s))
    out = run(["b64%sdec %s" % (form, hx(s)) for form, s in lasts])
    n_last_ok = 0
    for (form, s), o in zip(lasts, out):
        want = ref_url(s) if form == "url" else ref_std(s)
        check(o == dec_out(want), "%s last character %r: got %s, want %s" % (form, s, o, dec_out(want)))
        if want is not None:
            accepted.append((form, s, want))
            n_last_ok += 1

    # encode(decode s) = s for every accepted text.
    out = run(["b64%senc %s" % (form, hx(x)) for form, s, x in accepted])
    for (form, s, x), o in zip(accepted, out):
        check(o == text_out(s), "%s encode(decode %r) is the text" % (form, s))

    print("%d checks: %d RFC vectors, %d random strings, %d mutants (%d refused), %d last characters "
          "(%d canonical), %d re-encodings, in %d requests"
          % (counts["checks"], n_vectors, n_random, len(mutants), n_refused, len(lasts), n_last_ok,
             len(accepted), counts["requests"]))
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
