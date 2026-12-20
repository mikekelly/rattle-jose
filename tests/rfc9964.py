"""RFC 9964 Appendix A.1's published ML-DSA-65 JWS (testdata/rfc9964/ml-dsa-65.json).

1. Through the I1 wrapper (`i1verifyjws PK P Q SIG`, `sig::verify_jws` on a fresh log) on its
   exact encoded components P and Q (ASCII), with the RFC's key: `true`. A one-character change
   in P, in Q, a one-bit change in the signature, the components swapped or a different key:
   `false`. P ‖ "." ‖ Q is checked to be the RFC's `raw_to_be_signed`, independently.
2. Through `jwsverify` (jose_jws::verify_jws), as a flattened JSON body built from the compact
   form: refused as `malformed`, since its header has no `nonce` or `url` (MODE `kid`, the
   lookup knowing the RFC's kid with the RFC's key). Skipped with a note while the driver does
   not answer `jwsverify`.

Run: python3 -I tests/rfc9964.py. JOSECLI=path overrides bazel-bin/cli/josecli. Exits 0 only if
every check that ran passes.
"""

import base64
import json
import os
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


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hx(b):
    return b.hex() if b else "-"


def run(lines):
    data = "".join(l + "\n" for l in lines).encode()
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    if p.returncode == 2 and p.stdout == b"":
        return None
    if p.returncode != 0:
        raise SystemExit("driver exited %d: %s" % (p.returncode, p.stderr.decode(errors="replace")[:500]))
    out = p.stdout.decode().split("\n")
    assert out[-1] == "" and len(out) == len(lines) + 1
    return out[:-1]


def flip_char(s, i):
    c = s[i]
    return s[:i] + ("B" if c != "B" else "C") + s[i + 1:]


def main():
    fig = json.load(open(os.path.join(ROOT, "testdata", "rfc9964", "ml-dsa-65.json")))
    pk = unb64u(fig["jwk"]["pub"])
    P, Q, S = fig["jws"].split(".")
    sig = unb64u(S)
    check(len(pk) == 1952 and len(sig) == 3309, "the example's key and signature have ML-DSA-65's sizes")
    check((P + "." + Q).encode().hex() == fig["raw_to_be_signed"].lower(), "P.Q is the RFC's raw_to_be_signed")
    header = json.loads(unb64u(P))
    check(header == {"alg": "ML-DSA-65", "kid": fig["jwk"]["kid"]}, "the protected header is alg and kid only")

    bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
    other_pk = bytes([pk[0] ^ 1]) + pk[1:]
    cases = [
        ("the published JWS", pk, P, Q, sig, "true"),
        ("one character of P changed", pk, flip_char(P, 10), Q, sig, "false"),
        ("one character of Q changed", pk, P, flip_char(Q, 5), sig, "false"),
        ("the last character of Q dropped", pk, P, Q[:-1], sig, "false"),
        ("one bit of the signature changed", pk, P, Q, bad_sig, "false"),
        ("P and Q swapped", pk, Q, P, sig, "false"),
        ("another key (one bit changed)", other_pk, P, Q, sig, "false"),
        ("the decoded payload signed in place of Q", pk, P, unb64u(Q).decode("utf-8", "replace"), sig, "false"),
    ]
    reqs = ["i1verifyjws %s %s %s %s" % (k.hex(), hx(p.encode()), hx(q.encode()), s.hex()) for _, k, p, q, s, _ in cases]
    out = run(reqs)
    if out is None:
        print("note: the driver does not answer `i1verifyjws` yet; part 1 skipped")
    else:
        for (what, *_, want), o in zip(cases, out):
            check(o == want, "i1verifyjws, %s: %s" % (what, want))

    body = json.dumps({"protected": P, "payload": Q, "signature": S}, separators=(",", ":")).encode()
    kid = fig["jwk"]["kid"].encode()
    out = run(["jwsverify 0 %s %s kid %s %s" % (body.hex(), b"https://example.test/acme".hex(), kid.hex(), pk.hex())])
    if out is None or out[0].startswith("stub"):
        print("note: the driver does not answer `jwsverify` yet; part 2 skipped")
    else:
        check(out[0] == "malformed 0", "jwsverify refuses the RFC's JWS as malformed (no nonce, no url), log unchanged: %s" % out[0])
    print("%d checks, %d failure(s)" % (counts["checks"], len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
