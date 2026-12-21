"""Interoperability of the driver's ML-DSA-65 JWS with OpenSSL (3.5), in both directions, over
the exact ASCII signing input P ‖ '.' ‖ Q (no trailing newline, no digest, empty context, pure
ML-DSA: `openssl pkeyutl -rawin`).

    python3 -I tests/interop.py        # the binary: bazel-bin/cli/josecli, or $JOSECLI

(a) josecli → OpenSSL. `jwssign` makes a body; Python's `json` and `base64` (not the driver)
    take it apart: exactly the members protected, payload and signature; the header's members
    alg, nonce, url and jwk (kty AKP, alg ML-DSA-65, pub equal to `jwskey`'s) or kid; the
    payload as given; a 3,309-byte signature. OpenSSL then verifies the signature over P.Q
    with the key as SPKI DER (the 22-byte ML-DSA-65 prefix and `jwskey`'s 1,952 bytes). Also
    `jwssignraw` on P.Q built here. One changed message per signature must fail.
(b) OpenSSL → josecli. `openssl genpkey -algorithm ML-DSA-65`; a header with that key's raw
    public key as its jwk; OpenSSL signs P.Q; `jwsverify` in MODE jwk (and MODE kid, with the
    key as the account's) must answer ok with the header's values, and `i1verifyjws` (the I1
    wrapper on P, Q, S) true. One changed message per signature must fail.

(c) jwssign → jwsverify, the round trip on the driver (the executable check of
    sign/lemmas/RoundTrip.antt): each `jwssign` body, unchanged, goes to `jwsverify` with the
    route and lookup of its form (MODE jwk with no account for a jwk header; MODE kid with the
    account KID → `jwskey`'s key for a kid header), at FILL 0 and 255; the answer must be
    exactly `ok` with the key or kid, nonce, url and payload that were signed, ENTRY FILL and
    LOGLEN FILL + 1. The same body in the other MODE must be `wrongform`, and with another
    expected url `wrongurl`. Then the whole `Checked` value: `jwscheck` (jose_jws::check) on
    each body must answer exactly the key or kid, nonce, url and payload that were signed, P
    (the canonical header for them, which is also the body's `protected`), Q (base64url of the
    payload, the body's `payload`) and s (the 3,309 bytes that OpenSSL verified over P.Q in
    (a)): the equation `check (serialize P Q (encode_url s)) ≡ Ok ((nonce, url, key), payload,
    P, Q, s)` of sign/lemmas/RoundTrip.antt, on the executable.

Three driver keys and three OpenSSL keys; payloads of 0 (POST-as-GET), 2 (`{}`), 59, 1,000 and
12,288 bytes; both jwk and kid forms for each key and payload. Files only in a private temporary
directory. Every command is mandatory: a missing one, or any driver failure, stops the test with
a failure (no skips), and each section must complete its expected number of checks.
"""

import base64
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jwslib as J  # noqa: E402
from jwslib import b64u, envelope, header, hx  # noqa: E402

URL = b"https://ca.test/acme/new-order"
KID = b"https://ca.test/acme/acct/7"
failures = []
counts = {"checks": 0, "signatures": 0}


def check(cond, what):
    counts["checks"] += 1
    if not cond:
        failures.append(what)
        print("FAIL " + what)


def unb64u(s):
    """Python's own decoding of unpadded base64url text (str)."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def payloads():
    rng = random.Random(9964)
    return [b"", b"{}", b'{"identifiers":[{"type":"dns","value":"www.example.test"}]}',
            bytes(rng.randrange(256) for _ in range(1000)), bytes(rng.randrange(256) for _ in range(12288))]


def changed(msg):
    """The message with one bit of its middle byte flipped."""
    i = len(msg) // 2
    return msg[:i] + bytes([msg[i] ^ 1]) + msg[i + 1:]


def main():
    tmp = J.private_dir()
    J.require("jwskey 0a01", "jwssignraw 0a01 0b01 61 62", "jwssign 0a01 0b01 %s %s jwk -" % (hx(b"n"), hx(URL)),
              J.verify_line(0, b"{}", URL, "jwk", None, None),
              "i1verifyjws %s 61 62 %s" % (hx(b"\0" * J.PUB_LEN), hx(b"\0" * J.SIG_LEN)))
    section = {}

    def sec(name, cond, what):
        section[name] = section.get(name, 0) + 1
        check(cond, what)

    names = ["0a01", "0a02", "0a03"]
    pls = payloads()
    forms = ["jwk", "kid:" + KID.hex()]
    pubs = {n: bytes.fromhex(a) for n, a in zip(names, J.answers(["jwskey " + n for n in names]))}
    for n in names:
        sec("keys", len(pubs[n]) == J.PUB_LEN, "jwskey %s: %d bytes" % (n, len(pubs[n])))
    sec("keys", len(set(pubs.values())) == len(names), "jwskey: distinct names give distinct keys")

    # ---- (a) josecli → OpenSSL, through jwssign
    lines, wants = [], []
    for i, n in enumerate(names):
        for j, pl in enumerate(pls):
            for f, form in enumerate(forms):
                nonce = b"nonce-%d-%d-%d" % (i, j, f)
                lines.append("jwssign %s 0c%02x%02x%02x %s %s %s %s" % (n, i, j, f, hx(nonce), hx(URL), form, hx(pl)))
                wants.append((n, form, nonce, pl))
    bodies = []
    for (n, form, nonce, pl), a in zip(wants, J.answers(lines)):
        label = "jwssign %s %s payload %d bytes" % (n, form[:3], len(pl))
        if a in ("refused", "logfull", "signerror"):
            sec("a", False, "%s: answered %s" % (label, a))
            continue
        body = bytes.fromhex(a)
        bodies.append((n, form, nonce, pl, body))
        env = json.loads(body)
        sec("a", sorted(env) == ["payload", "protected", "signature"], "%s: envelope members %s" % (label, sorted(env)))
        P, Q, S = env["protected"], env["payload"], env["signature"]
        h = json.loads(unb64u(P))
        sec("a", h.get("alg") == J.ALG and h.get("nonce") == nonce.decode() and h.get("url") == URL.decode(),
            "%s: header %r" % (label, {k: h[k] for k in h if k != "jwk"}))
        if form == "jwk":
            k = h.get("jwk", {})
            sec("a", sorted(h) == ["alg", "jwk", "nonce", "url"] and sorted(k) == ["alg", "kty", "pub"]
                and k.get("kty") == "AKP" and k.get("alg") == J.ALG and unb64u(k.get("pub", "")) == pubs[n],
                "%s: the header or its jwk is not jwskey's AKP key" % label)
        else:
            sec("a", sorted(h) == ["alg", "kid", "nonce", "url"] and h.get("kid") == KID.decode(), "%s: header %s" % (label, sorted(h)))
        sec("a", unb64u(Q) == pl, "%s: payload" % label)
        sig = unb64u(S)
        sec("a", len(sig) == J.SIG_LEN, "%s: signature of %d bytes" % (label, len(sig)))
        msg = (P + "." + Q).encode("ascii")
        sec("a", J.openssl_verify(tmp.name, pubs[n], msg, sig), "%s: OpenSSL refuses the signature over P.Q" % label)
        sec("a", not J.openssl_verify(tmp.name, pubs[n], changed(msg), sig), "%s: OpenSSL accepts a changed P.Q" % label)
        counts["signatures"] += 1

    # ---- (a) josecli → OpenSSL, through jwssignraw on P.Q built here
    for n in names:
        key = J.DriverKey(n)
        for pl in pls:
            p, q = b64u(header(pub=pubs[n], url=URL)), b64u(pl)
            sig = key.sign_pq(p, q)
            sec("a-raw", J.openssl_verify(tmp.name, pubs[n], p + b"." + q, sig), "jwssignraw %s: OpenSSL refuses" % n)
            sec("a-raw", not J.openssl_verify(tmp.name, pubs[n], changed(p + b"." + q), sig), "jwssignraw %s: OpenSSL accepts a changed P.Q" % n)
            counts["signatures"] += 1

    # ---- (b) OpenSSL → josecli
    vlines, vwant, ilines, iwant = [], [], [], []
    for i in range(3):
        key = J.OpenSSLKey(tmp.name, "o%d" % i)
        for j, pl in enumerate(pls):
            nonce = b"o-nonce-%d-%d" % (i, j)
            for mode in ("jwk", "kid"):
                h = header(nonce=nonce, url=URL, pub=key.pub) if mode == "jwk" else header(nonce=nonce, url=URL, kid=KID)
                p, q = b64u(h), b64u(pl)
                sig = key.sign_pq(p, q)
                counts["signatures"] += 1
                bad = key.sign_pq(p, b64u(changed(pl) if pl else b"x"))   # a signature over another message
                body, badbody = envelope(p, q, b64u(sig)), envelope(p, q, b64u(bad))
                head = "ok jwk %s" % hx(key.pub) if mode == "jwk" else "ok kid %s" % hx(KID)
                kid, pk = (KID, key.pub) if mode == "kid" else (None, None)
                vlines += [J.verify_line(0, body, URL, mode, kid, pk), J.verify_line(0, badbody, URL, mode, kid, pk)]
                vwant += ["%s %s %s %s 0 1" % (head, hx(nonce), hx(URL), hx(pl)), "badsig 1"]
                ilines += ["i1verifyjws %s %s %s %s" % (hx(key.pub), hx(p), hx(q), hx(sig)),
                           "i1verifyjws %s %s %s %s" % (hx(key.pub), hx(p), hx(q), hx(bad)),
                           "i1verifyjws %s %s %s %s" % (hx(key.pub), hx(changed(p)), hx(q), hx(sig))]
                iwant += ["true", "false", "false"]
    for line, w, g in zip(vlines, vwant, J.answers(vlines)):
        sec("b-jwsverify", g == w, "jwsverify on an OpenSSL signature: want %s, got %s" % (w[:80], g[:80]))
    for line, w, g in zip(ilines, iwant, J.answers(ilines)):
        sec("b-i1verifyjws", g == w, "i1verifyjws on an OpenSSL signature: want %s, got %s (%s)" % (w, g, line[:60]))

    # ---- (c) jwssign → jwsverify, the body unchanged
    rlines, rwant = [], []
    for n, form, nonce, pl, body in bodies:
        if form == "jwk":
            mode, kid, pk, head = "jwk", None, None, "ok jwk %s" % hx(pubs[n])
            other = J.verify_line(0, body, URL, "kid", KID, pubs[n])
        else:
            mode, kid, pk, head = "kid", KID, pubs[n], "ok kid %s" % hx(KID)
            other = J.verify_line(0, body, URL, "jwk", None, None)
        for fill in (0, 255):
            rlines.append(J.verify_line(fill, body, URL, mode, kid, pk))
            rwant.append("%s %s %s %s %d %d" % (head, hx(nonce), hx(URL), hx(pl), fill, fill + 1))
        rlines += [other, J.verify_line(0, body, URL + b"/", mode, kid, pk)]
        rwant += ["wrongform 0", "wrongurl 0"]
    for line, w, g in zip(rlines, rwant, J.answers(rlines)):
        sec("c", g == w, "round trip jwssign → jwsverify: want %s, got %s" % (w[:100], g[:100]))

    # ---- (c) the whole Checked value of each jwssign body, by jwscheck
    clines, cwant = [], []
    for n, form, nonce, pl, body in bodies:
        env = json.loads(body)
        P, Q, sig = env["protected"].encode("ascii"), env["payload"].encode("ascii"), unb64u(env["signature"])
        if form == "jwk":
            canonical, head = header(nonce=nonce, url=URL, pub=pubs[n]), "ok jwk %s" % hx(pubs[n])
        else:
            canonical, head = header(nonce=nonce, url=URL, kid=KID), "ok kid %s" % hx(KID)
        sec("c-check", P == b64u(canonical) and Q == b64u(pl),
            "jwssign %s %s payload %d bytes: P or Q is not the canonical encoding of what was signed" % (n, form[:3], len(pl)))
        clines.append("jwscheck %s" % hx(body))
        cwant.append("%s %s %s %s %s %s %s" % (head, hx(nonce), hx(URL), hx(pl), hx(P), hx(Q), hx(sig)))
    for line, w, g in zip(clines, cwant, J.answers(clines)):
        sec("c-check", g == w, "jwscheck on a jwssign body: want %s, got %s" % (w[:100], g[:100]))

    n_sign = len(names) * len(pls) * len(forms)
    want = {"keys": len(names) + 1, "a": 7 * n_sign, "a-raw": 2 * len(names) * len(pls),
            "b-jwsverify": 3 * len(pls) * 2 * 2, "b-i1verifyjws": 3 * len(pls) * 2 * 3, "c": 4 * n_sign,
            "c-check": 2 * n_sign}
    for name, n in want.items():
        check(section.get(name, 0) == n, "section %s completed %d checks, expected %d" % (name, section.get(name, 0), n))
    print("sections: " + ", ".join("%s %d/%d" % (k, section.get(k, 0), want[k]) for k in want))
    print("interop: %d signatures across OpenSSL and josecli, %d round trips, %d checks, %d failures"
          % (counts["signatures"], len(bodies), counts["checks"], len(failures)))
    tmp.cleanup()
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
