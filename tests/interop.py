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

Several keys and payloads, the empty payload (POST-as-GET) included. Files only in a private
temporary directory. Commands that the driver does not have yet are skipped, and the summary
says which.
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
    skipped = []

    # ---- (a) josecli → OpenSSL
    names = ["0a01", "0a02", "0a03"]
    if J.has("jwskey 0a01"):
        pubs = {n: bytes.fromhex(a) for n, a in zip(names, J.answers(["jwskey " + n for n in names]))}
        for n in names:
            check(len(pubs[n]) == J.PUB_LEN, "jwskey %s: %d bytes" % (n, len(pubs[n])))
        check(len(set(pubs.values())) == len(names), "jwskey: distinct names give distinct keys")
        have_sign = J.has("jwssign 0a01 0b01 %s %s jwk -" % (hx(b"n"), hx(URL)))
        have_raw = J.has("jwssignraw 0a01 0b01 61 62")
        if have_sign:
            lines, wants = [], []
            for i, n in enumerate(names):
                for j, pl in enumerate(payloads()):
                    form = "jwk" if (i + j) % 2 == 0 else "kid:" + KID.hex()
                    nonce = b"nonce-%d-%d" % (i, j)
                    lines.append("jwssign %s 0c%02x%02x %s %s %s %s" % (n, i, j, hx(nonce), hx(URL), form, hx(pl)))
                    wants.append((n, form, nonce, pl))
            for (n, form, nonce, pl), a in zip(wants, J.answers(lines)):
                label = "jwssign %s %s payload %d bytes" % (n, form, len(pl))
                if a in ("refused", "logfull", "signerror"):
                    check(False, "%s: answered %s" % (label, a))
                    continue
                body = bytes.fromhex(a)
                env = json.loads(body)
                check(sorted(env) == ["payload", "protected", "signature"], "%s: envelope members %s" % (label, sorted(env)))
                P, Q, S = env["protected"], env["payload"], env["signature"]
                h = json.loads(unb64u(P))
                keys = sorted(h)
                check(h.get("alg") == J.ALG and h.get("nonce") == nonce.decode() and h.get("url") == URL.decode(),
                      "%s: header %r" % (label, {k: h[k] for k in h if k != "jwk"}))
                if form == "jwk":
                    check(keys == ["alg", "jwk", "nonce", "url"], "%s: header members %s" % (label, keys))
                    k = h.get("jwk", {})
                    check(sorted(k) == ["alg", "kty", "pub"] and k.get("kty") == "AKP" and k.get("alg") == J.ALG
                          and unb64u(k.get("pub", "")) == pubs[n], "%s: the jwk is not jwskey's AKP key" % label)
                else:
                    check(keys == ["alg", "kid", "nonce", "url"] and h.get("kid") == KID.decode(), "%s: header %s" % (label, keys))
                check(unb64u(Q) == pl, "%s: payload" % label)
                sig = unb64u(S)
                check(len(sig) == J.SIG_LEN, "%s: signature of %d bytes" % (label, len(sig)))
                msg = (P + "." + Q).encode("ascii")
                check(J.openssl_verify(tmp.name, pubs[n], msg, sig), "%s: OpenSSL refuses the signature over P.Q" % label)
                check(not J.openssl_verify(tmp.name, pubs[n], changed(msg), sig), "%s: OpenSSL accepts a changed P.Q" % label)
                counts["signatures"] += 1
        else:
            skipped.append("(a) jwssign")
        if have_raw:
            for n in names:
                key = J.DriverKey(n)
                for pl in payloads():
                    p, q = b64u(header(pub=pubs[n], url=URL)), b64u(pl)
                    sig = key.sign_pq(p, q)
                    check(J.openssl_verify(tmp.name, pubs[n], p + b"." + q, sig), "jwssignraw %s: OpenSSL refuses" % n)
                    check(not J.openssl_verify(tmp.name, pubs[n], changed(p + b"." + q), sig), "jwssignraw %s: OpenSSL accepts a changed P.Q" % n)
                    counts["signatures"] += 1
        else:
            skipped.append("(a) jwssignraw")
    else:
        skipped.append("(a) jwskey, jwssign, jwssignraw")

    # ---- (b) OpenSSL → josecli
    have_verify = J.has(J.verify_line(0, b"{}", URL, "jwk", None, None))
    have_i1 = J.has("i1verifyjws %s 61 62 %s" % (hx(b"\0" * J.PUB_LEN), hx(b"\0" * J.SIG_LEN)))
    vlines, vwant, ilines, iwant = [], [], [], []
    for i in range(3):
        key = J.OpenSSLKey(tmp.name, "o%d" % i)
        for j, pl in enumerate(payloads()):
            nonce = b"o-nonce-%d-%d" % (i, j)
            for mode in ("jwk", "kid"):
                h = header(nonce=nonce, url=URL, pub=key.pub) if mode == "jwk" else header(nonce=nonce, url=URL, kid=KID)
                p, q = b64u(h), b64u(pl)
                sig = key.sign_pq(p, q)
                counts["signatures"] += 1
                bad = key.sign_pq(p, b64u(changed(pl) if pl else b"x"))   # a signature over another message
                body, badbody = envelope(p, q, b64u(sig)), envelope(p, q, b64u(bad))
                head = "ok jwk %s" % hx(key.pub) if mode == "jwk" else "ok kid %s" % hx(KID)
                vlines.append(J.verify_line(0, body, URL, mode, KID if mode == "kid" else None, key.pub if mode == "kid" else None))
                vwant.append("%s %s %s %s 0 1" % (head, hx(nonce), hx(URL), hx(pl)))
                vlines.append(J.verify_line(0, badbody, URL, mode, KID if mode == "kid" else None, key.pub if mode == "kid" else None))
                vwant.append("badsig 1")
                ilines += ["i1verifyjws %s %s %s %s" % (hx(key.pub), hx(p), hx(q), hx(sig)),
                           "i1verifyjws %s %s %s %s" % (hx(key.pub), hx(p), hx(q), hx(bad)),
                           "i1verifyjws %s %s %s %s" % (hx(key.pub), hx(changed(p)), hx(q), hx(sig))]
                iwant += ["true", "false", "false"]
    if have_verify:
        for line, w, g in zip(vlines, vwant, J.answers(vlines)):
            check(g == w, "jwsverify on an OpenSSL signature: want %s, got %s" % (w[:80], g[:80]))
    else:
        skipped.append("(b) jwsverify (%d requests)" % len(vlines))
    if have_i1:
        for line, w, g in zip(ilines, iwant, J.answers(ilines)):
            check(g == w, "i1verifyjws on an OpenSSL signature: want %s, got %s (%s)" % (w, g, line[:60]))
    else:
        skipped.append("(b) i1verifyjws (%d requests)" % len(ilines))

    if skipped:
        print("SKIPPED, not in the driver yet: " + "; ".join(skipped))
    print("interop: %d signatures across OpenSSL and josecli, %d checks, %d failures%s"
          % (counts["signatures"], counts["checks"], len(failures), " (PARTIAL: see SKIPPED)" if skipped else ""))
    tmp.cleanup()
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
