"""JWK thumbprints of AKP ML-DSA keys (RFC 7638 §3, RFC 9964 §6) and ACME key authorizations
(RFC 8555 §8.1), C's first milestone (docs/PLAN.md §7).

1. Independently of the driver: for each of RFC 9964 Appendix A.1's three JWKs (ML-DSA-44, -65,
   -87, testdata/rfc9964/), SHA-256 (Python's `hashlib`) over the exact bytes
   `{"alg":"ML-DSA-NN","kty":"AKP","pub":"…"}` (members in RFC 7638 §3.3's order, no
   whitespace), base64url without padding, must be the RFC's `kid`.
2. The driver's `thumbprint PKHEX` (jose_thumb, ML-DSA-65 only) on the RFC's ML-DSA-65 key must
   give the RFC's `kid`, and on random 1,952-byte keys what Python computes.
3. The driver's `keyauth TOKENHEX PKHEX` must be token ‖ "." ‖ base64url(SHA-256(input)).

Part 1 needs nothing but the RFC data. The commands of parts 2 and 3 are mandatory: if the driver
does not answer them, the test fails (no skips), and it fails unless it completed exactly the
expected number of checks.

Run: python3 -I tests/thumbprint.py. JOSECLI=path overrides bazel-bin/cli/josecli. Exits 0 only
if every expected check ran and passed.
"""

import base64
import hashlib
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.environ.get("JOSECLI") or os.path.join(ROOT, "bazel-bin", "cli", "josecli")
failures = []
counts = {"checks": 0}


def check(cond, what):
    counts["checks"] += 1
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    assert "=" not in s
    x = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert b64u(x) == s, "not canonical"
    return x


def thumbprint_input(alg, pub_b64u):
    return ('{"alg":"%s","kty":"AKP","pub":"%s"}' % (alg, pub_b64u)).encode("ascii")


def run(lines):
    """Answers, one per request. Every command here is mandatory: a driver that refuses the
    batch (exit 2: unknown command or malformed request) or fails in any other way is fatal."""
    data = "".join(l + "\n" for l in lines).encode()
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("FATAL: the driver exited %d on `%s …` (a mandatory command missing or refused): %s"
                         % (p.returncode, lines[0].split(" ")[0], p.stderr.decode(errors="replace")[:500]))
    out = p.stdout.decode().split("\n")
    if out[-1] != "" or len(out) != len(lines) + 1:
        raise SystemExit("FATAL: %d requests but %d answers" % (len(lines), len(out) - 1))
    return out[:-1]


def main():
    examples = {}
    for n, length in (("44", 1312), ("65", 1952), ("87", 2592)):
        fig = json.load(open(os.path.join(ROOT, "testdata", "rfc9964", "ml-dsa-%s.json" % n)))
        jwk = fig["jwk"]
        pub = unb64u(jwk["pub"])
        check(jwk["kty"] == "AKP" and jwk["alg"] == "ML-DSA-" + n, "RFC 9964 A.1 ML-DSA-%s: kty AKP, alg" % n)
        check(len(pub) == length, "RFC 9964 A.1 ML-DSA-%s: pub is %d bytes" % (n, length))
        check(pub.hex() == fig["raw_public_key"].lower(), "RFC 9964 A.1 ML-DSA-%s: pub is raw_public_key" % n)
        inp = thumbprint_input(jwk["alg"], jwk["pub"])
        kid = b64u(hashlib.sha256(inp).digest())
        check(kid == jwk["kid"], "RFC 9964 A.1 ML-DSA-%s: hashlib SHA-256 thumbprint is the RFC's kid %s" % (n, jwk["kid"]))
        examples[n] = (pub, jwk["kid"])

    pub65, kid65 = examples["65"]
    rng = random.Random(1)
    keys = [rng.randbytes(1952) for _ in range(64)] + [bytes(1952), b"\xff" * 1952]
    reqs = ["thumbprint " + pub65.hex()] + ["thumbprint " + k.hex() for k in keys]
    part1 = counts["checks"]
    out = run(reqs)
    check(out[0] == kid65, "driver thumbprint of RFC 9964's ML-DSA-65 key is its kid")
    for k, o in zip(keys, out[1:]):
        want = b64u(hashlib.sha256(thumbprint_input("ML-DSA-65", b64u(k))).digest())
        check(o == want, "driver thumbprint of a key starting %s" % k[:4].hex())
    tokens = [b"", b"a", b"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA",
              bytes(range(256)), b"x" * 4096]
    reqs = ["keyauth %s %s" % (t.hex() or "-", k.hex()) for t in tokens for k in (pub65, keys[0])]
    out = run(reqs)
    i = 0
    for t in tokens:
        for k in (pub65, keys[0]):
            want = t + b"." + b64u(hashlib.sha256(thumbprint_input("ML-DSA-65", b64u(k))).digest()).encode()
            check(out[i] == want.hex(), "driver keyauth, token of %d bytes" % len(t))
            i += 1
    # Every section must have run: part 1 (four checks per RFC example), part 2 (the RFC key
    # and each random key), part 3 (each token with two keys).
    want = 4 * 3 + 1 + len(keys) + 2 * len(tokens)
    check(part1 == 4 * 3, "part 1 ran %d checks, expected 12" % part1)
    want += 1
    if counts["checks"] != want:
        failures.append("ran %d checks, expected %d" % (counts["checks"], want))
        print("FAIL ran %d checks, expected %d" % (counts["checks"], want))
    print("%d checks (expected %d), %d failure(s)" % (counts["checks"], want, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
