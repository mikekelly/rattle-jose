"""JWS conformance of the driver's `jwsverify` and `jwsnonce` (jose_jws), against the refusal
order of docs/PLAN.md §3.4 and tasks/WAVE2.md.

    python3 -I tests/jws.py [SEED]     # the binary: bazel-bin/cli/josecli, or $JOSECLI;
                                       # SEED of the random mutants, default 1

Envelopes and headers are written here as JSON text (so that duplicates, member order, escapes
and whitespace are the test's), and signed over P ‖ '.' ‖ Q by the driver's fixture account key
through `jwssignraw`; a second key is OpenSSL's ML-DSA-65 (OpenSSL 3.5). Each written case has
the row that the test's author expects; a reference written here from the documents
(tests/jwslib.py: its own JSON subset parser, base64url by Python, signatures checked by
OpenSSL) computes the whole expected answer, and must agree with the author's row. The driver
must then give exactly that answer, for `jwsverify` and for `jwsnonce`. Covered: every refusal
row; every adjacent pair of rows (the earlier wins); both sides of each bound (body 32,768,
protected 4,096 bytes / 5,462 characters, payload 12,288 bytes, signature 3,309 bytes, pub
1,952 bytes, url 256 bytes, FILL 255/256); duplicates literal and after unescaping; jwk+kid and
neither; priv, b64, crit, typ, header, signatures; alg absent, null, other strings; wrong urls;
jwk/kid in each MODE; unknown kid; POST-as-GET against `{}`; escaped base64url characters; the
re-serialization check (whitespace and member order); one-bit changes of the signature. Every
written case not already at FILL 256 runs again at FILL 256, where everything that passes rows
1-7 must be `logfull` and an earlier refusal must keep its row, with the log unchanged. Then 600
random mutants (300 of bodies, 300 of re-signed headers), at their own FILL only. `jwsnonce` is
checked on every case's body (written, repeated and mutant).

The reference's JSON subset parser is also checked against the driver's `json` command on every
body and header. Every command is mandatory: a missing one, or any driver failure, stops the
test with a failure (no skips), and each section must complete its expected number of checks.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jwslib as J  # noqa: E402
from jwslib import b64u, envelope, header, hx, jstr, jwk, obj  # noqa: E402

URL = b"https://ca.test/acme/new-account"
KID = b"https://ca.test/acme/acct/1"
PAYLOAD = b'{"termsOfServiceAgreed":true}'
MUTANTS = 300
SEED = int(sys.argv[1]) if len(sys.argv) > 1 else 1
section = {"reference": 0, "json": 0, "jwsverify": 0, "jwsnonce": 0}

failures = []
counts = {"cases": 0, "checks": 0, "requests": 0}


def check(cond, what):
    counts["checks"] += 1
    if not cond:
        failures.append(what)
        if len(failures) <= 40:
            print("FAIL " + what)


class Case:
    def __init__(self, label, want, body, url=URL, mode="jwk", kid=None, pk=None, fill=0):
        self.label, self.want, self.body, self.url = label, want, body, url
        self.mode, self.kid, self.pk, self.fill = mode, kid, pk, fill


def main():
    tmp = J.private_dir()
    # Every command is mandatory: a missing one stops the test (no skips).
    J.require("jwskey 0a01", "jwssignraw 0a01 0b01 61 62", "json 7b7d", "jwsnonce 7b7d",
              J.verify_line(0, b"{}", URL, "jwk", None, None))
    k1 = J.DriverKey("0a01")
    k2 = J.OpenSSLKey(tmp.name, "k2")
    cases = []

    def add(label, want, body, **kw):
        cases.append(Case(label, want, body, **kw))

    def jws(h, payload=PAYLOAD, key=k1, signed_h=None, signed_payload=None, sig=None, mut=None,
            env=None, p=None, q=None):
        """A body over header bytes h and payload; the signature is key's over the P.Q of
        signed_h / signed_payload (default the same), unless given; `mut` alters its bytes."""
        P = b64u(h) if p is None else p
        Q = b64u(payload) if q is None else q
        sP = b64u(signed_h) if signed_h is not None else P
        sQ = b64u(signed_payload) if signed_payload is not None else Q
        s = sig if sig is not None else key.sign_pq(sP, sQ)
        if mut:
            s = mut(s)
        S = b64u(s)
        return (env or envelope)(P, Q, S)

    H = header(pub=k1.pub)                       # jwk form
    HK = header(kid=KID, url=URL)                # kid form
    base = jws(H)

    # ---- Accepted
    add("ok, jwk", "ok", base)
    add("ok, kid", "ok", jws(HK), mode="kid", kid=KID, pk=k1.pub)
    add("ok, jwk, the key's member order pub, alg, kty", "ok",
        jws(header(jwk_json=jwk(k1.pub, [(b"pub", jstr(b64u(k1.pub))), (b"alg", jstr(J.ALG)), (b"kty", jstr("AKP"))]))))
    add("ok, empty nonce", "ok", jws(header(nonce=b"", pub=k1.pub)))
    add("ok, alg written with an escape (ML\\u002dDSA-65)", "ok", jws(header(pub=k1.pub, alg=b'"ML\\u002dDSA-65"')))
    add("ok, header with whitespace, signed over those bytes", "ok", jws(header(pub=k1.pub, ws=b" \n")))
    add("ok, header members in another order, signed over those bytes", "ok",
        jws(header(pub=k1.pub, order=[b"url", b"jwk", b"alg", b"nonce"])))
    add("ok, body with whitespace", "ok", b" \t\r\n" + base + b"\n")
    add("ok, envelope members in another order", "ok",
        jws(H, env=lambda p, q, s: envelope(p, q, s, order=[b"signature", b"payload", b"protected"])))
    # POST-as-GET (empty payload) and {} (e30): each verifies only with its own signature.
    sig_get, sig_e30 = k1.sign_pq(b64u(H), b""), k1.sign_pq(b64u(H), b"e30")
    add("POST-as-GET, payload \"\"", "ok", jws(H, payload=b"", sig=sig_get))
    add("payload {} (e30)", "ok", jws(H, payload=b"{}", sig=sig_e30))
    add("POST-as-GET with the signature of {}", "badsig", jws(H, payload=b"", sig=sig_e30))
    add("{} with the signature of POST-as-GET", "badsig", jws(H, payload=b"{}", sig=sig_get))
    # Escaped base64url characters in the outer strings: the parser unescapes them, and the
    # signing input is the unescaped text, so the original signature still verifies.
    P, Q = b64u(H), b64u(PAYLOAD)
    s0 = k1.sign_pq(P, Q)
    S0 = b64u(s0)

    def esc(t, i):
        return b'"' + t[:i] + b"\\u%04x" % t[i] + t[i + 1:] + b'"'

    for i in (0, 7, len(P) - 1):
        add("protected with character %d written as \\u escape" % i, "ok",
            envelope(P, Q, S0, raw={b"protected": esc(P, i)}))
    add("payload with its first character written as \\u escape", "ok", envelope(P, Q, S0, raw={b"payload": esc(Q, 0)}))
    j = next((i for i, c in enumerate(P) if c in b"-_"), None)
    if j is not None:
        add("protected with a - or _ written as \\u escape", "ok", envelope(P, Q, S0, raw={b"protected": esc(P, j)}))
    add("signature with a character written as \\u escape", "ok", envelope(P, Q, S0, raw={b"signature": esc(S0, 5)}))

    # ---- Row 1: unreadable
    add("empty body", "unreadable", b"")
    add("body not JSON", "unreadable", b"x")
    add("body an array", "unreadable", b"[]")
    add("body a string", "unreadable", jstr(P))
    add("body null", "unreadable", b"null")
    add("body with a BOM", "unreadable", b"\xef\xbb\xbf" + base)
    add("body with trailing garbage", "unreadable", base + b"x")
    add("body with a number member", "unreadable", envelope(P, Q, S0, extra=[(b"n", b"1")]))
    add("no protected", "unreadable", envelope(P, Q, S0, drop=[b"protected"]))
    add("protected null", "unreadable", envelope(P, Q, S0, raw={b"protected": b"null"}))
    add("protected an object", "unreadable", envelope(P, Q, S0, raw={b"protected": b"{}"}))
    add("protected an array", "unreadable", envelope(P, Q, S0, raw={b"protected": b"[]"}))
    add("protected padded with =", "unreadable", envelope(P + b"=" * (-len(P) % 4 or 4), Q, S0))
    stdP = P.replace(b"-", b"+").replace(b"_", b"/")
    if stdP != P:
        add("protected in the standard alphabet", "unreadable", envelope(stdP, Q, S0))
    add("protected with a character outside the alphabet", "unreadable", envelope(P[:-1] + b"*", Q, S0))
    add("protected of length 1 mod 4", "unreadable", envelope(P + b"A" * ((1 - len(P)) % 4), Q, S0))
    for extra in (1, 2):   # headers of 3k + 1 and 3k + 2 bytes: 4 and 2 unused bits in the last character
        hb = H + b" " * ((extra - len(H)) % 3)
        Pb = b64u(hb)
        last = J.URL_ALPHABET.index(Pb[-1])
        assert last % 4 == 0
        add("protected (%d bytes) with non-zero unused bits" % len(hb), "unreadable",
            envelope(Pb[:-1] + J.URL_ALPHABET[last | 1:(last | 1) + 1], Q, S0))
    for label, hb in (("not JSON", b"not json"), ("an array", b"[]"), ("a string", b'"x"'), ("empty", b""),
                      ("with a number", header(pub=k1.pub, extra=[(b"n", b"1")])),
                      ("with a BOM", b"\xef\xbb\xbf" + H),
                      ("with a lone surrogate in nonce", header(pub=k1.pub, nonce=b"x").replace(b'"x"', b'"\\ud800"')),
                      ("with invalid UTF-8 in nonce", header(pub=k1.pub, nonce=b"x").replace(b'"x"', b'"\xff"')),
                      ("with an overlong UTF-8 in nonce", header(pub=k1.pub, nonce=b"x").replace(b'"x"', b'"\xc0\xaf"')),
                      ("with a raw control character in nonce", header(pub=k1.pub, nonce=b"x").replace(b'"x"', b'"\x01"')),
                      ("with a duplicate alg", header(pub=k1.pub, extra=[(b"alg", jstr(J.ALG))])),
                      ("with a duplicate url after unescaping (\\u0075rl)", header(pub=k1.pub, extra=[(b'"\\u0075rl"', jstr(URL))])),
                      ("with a duplicate nonce", header(pub=k1.pub, extra=[(b"nonce", jstr("n2"))])),
                      ("with a duplicate member inside jwk", header(jwk_json=jwk(k1.pub)[:-1] + b',"kty":"AKP"}')),
                      ("with trailing garbage", H + b"x")):
        add("header %s" % label, "unreadable", jws(hb))
    add("envelope with a duplicate payload", "unreadable", envelope(P, Q, S0, extra=[(b"payload", jstr(Q))]))
    add("envelope with a duplicate protected", "unreadable", envelope(P, Q, S0, extra=[(b"protected", jstr(P))]))
    add("envelope with a duplicate signature", "unreadable", envelope(P, Q, S0, extra=[(b"signature", jstr(S0))]))
    add("envelope with a duplicate payload after unescaping (\\u0070ayload)", "unreadable",
        envelope(P, Q, S0, extra=[(b'"\\u0070ayload"', jstr(Q))]))
    # Bounds of row 1: the body, and the protected header (4,096 bytes are 5,462 characters).
    pad = J.MAX_BODY - len(base)
    add("body of 32,768 bytes (whitespace)", "ok", b"{" + b" " * pad + base[1:])
    add("body of 32,769 bytes (whitespace)", "unreadable", b"{" + b" " * (pad + 1) + base[1:])
    for n, want in ((J.MAX_HEADER, "ok"), (J.MAX_HEADER + 1, "unreadable"), (J.MAX_HEADER + 2, "unreadable")):
        hb = H + b" " * (n - len(H))
        assert len(hb) == n
        add("protected header of %d bytes (%d characters)" % (n, len(b64u(hb))), want, jws(hb))

    # ---- Row 2: badalg
    for label, alg in (("absent", None), ("null", b"null"), ("true", b"true"), ("ES256", jstr("ES256")),
                       ("ml-dsa-65", jstr("ml-dsa-65")), ("ML-DSA-44", jstr("ML-DSA-44")), ("ML-DSA-65 + space", jstr("ML-DSA-65 ")),
                       ("an object", b"{}"), ("an array", b'["ML-DSA-65"]'), ("empty", jstr(""))):
        hb = header(pub=k1.pub, drop=[b"alg"]) if alg is None else header(pub=k1.pub, alg=alg)
        add("alg %s" % label, "badalg", jws(hb))

    # ---- Row 3: badkey
    pubs = b64u(k1.pub)
    for label, key in (("with priv", jwk(k1.pub)[:-1] + b',"priv":"AAAA"}'),
                       ("with an extra member", jwk(k1.pub)[:-1] + b',"use":"sig"}'),
                       ("kty OKP", jwk(k1.pub, [(b"kty", jstr("OKP")), (b"alg", jstr(J.ALG)), (b"pub", jstr(pubs))])),
                       ("without alg", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"pub", jstr(pubs))])),
                       ("alg ML-DSA-44", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"alg", jstr("ML-DSA-44")), (b"pub", jstr(pubs))])),
                       ("without pub", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"alg", jstr(J.ALG))])),
                       ("pub of 1,951 bytes", jwk(k1.pub[:-1])),
                       ("pub of 1,953 bytes", jwk(k1.pub + b"\0")),
                       ("pub padded with =", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"alg", jstr(J.ALG)), (b"pub", jstr(pubs + b"=" * (-len(pubs) % 4 or 4)))])),
                       ("pub in the standard alphabet", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"alg", jstr(J.ALG)), (b"pub", jstr(pubs.replace(b"-", b"+").replace(b"_", b"/")))]) if b"-" in pubs or b"_" in pubs else None),
                       ("pub null", jwk(k1.pub, [(b"kty", jstr("AKP")), (b"alg", jstr(J.ALG)), (b"pub", b"null")])),
                       ("a string", jstr(b"AKP")), ("null", b"null"), ("an empty object", b"{}")):
        if key is not None:
            add("jwk %s" % label, "badkey", jws(header(extra=[(b"jwk", key)])))
    add("jwk pub of 1,952 bytes (the bound, accepted)", "ok", base)

    # ---- Row 4: malformed
    add("no payload", "malformed", envelope(P, Q, S0, drop=[b"payload"]))
    add("no signature", "malformed", envelope(P, Q, S0, drop=[b"signature"]))
    add("envelope with header", "malformed", envelope(P, Q, S0, extra=[(b"header", b"{}")]))
    add("envelope with signatures", "malformed", envelope(P, Q, S0, extra=[(b"signatures", b"[]")]))
    add("payload null", "malformed", envelope(P, Q, S0, raw={b"payload": b"null"}))
    add("payload an object", "malformed", envelope(P, Q, S0, raw={b"payload": b"{}"}))
    add("signature null", "malformed", envelope(P, Q, S0, raw={b"signature": b"null"}))
    for name, value in ((b"b64", b"false"), (b"crit", b'["b64"]'), (b"typ", jstr("JWT")), (b"jku", jstr("https://x.test/")),
                        (b"cty", jstr("json"))):
        add("header with %s" % name.decode(), "malformed", jws(header(pub=k1.pub, extra=[(name, value)])))
    add("header with jwk and kid", "malformed", jws(header(pub=k1.pub, kid=KID)))
    add("header with jwk and kid, MODE kid", "malformed", jws(header(pub=k1.pub, kid=KID)), mode="kid", kid=KID, pk=k1.pub)
    add("header with neither jwk nor kid", "malformed", jws(header()))
    add("header without nonce", "malformed", jws(header(pub=k1.pub, drop=[b"nonce"])))
    add("header with nonce null", "malformed", jws(header(pub=k1.pub).replace(b'"nonce":"nonce-1"', b'"nonce":null')))
    add("header with nonce an object", "malformed", jws(header(pub=k1.pub).replace(b'"nonce":"nonce-1"', b'"nonce":{}')))
    add("header without url", "malformed", jws(header(pub=k1.pub, drop=[b"url"])))
    add("header with url null", "malformed", jws(header(pub=k1.pub).replace(jstr(URL), b"null")))
    add("header with kid null", "malformed", jws(header(kid=b"x").replace(b'"kid":"x"', b'"kid":null')), mode="kid", kid=KID, pk=k1.pub)
    add("payload padded with =", "malformed", envelope(P, Q + b"=" * (-len(Q) % 4 or 4), S0))
    add("payload with a character outside the alphabet", "malformed", envelope(P, Q[:-1] + b"+", S0))
    add("signature padded with =", "malformed", envelope(P, Q, S0 + b"=" * (-len(S0) % 4 or 4)))
    add("signature of 3,308 bytes", "malformed", jws(H, mut=lambda s: s[:-1]))
    add("signature of 3,310 bytes", "malformed", jws(H, mut=lambda s: s + b"\0"))
    add("signature empty", "malformed", envelope(P, Q, b""))
    # Bounds: url 256 / 257 bytes, payload 12,288 / 12,289 bytes.
    u256 = b"https://ca.test/" + b"a" * (J.MAX_URL - 16)
    add("url of 256 bytes", "ok", jws(header(pub=k1.pub, url=u256)), url=u256)
    add("url of 257 bytes", "malformed", jws(header(pub=k1.pub, url=u256 + b"a")), url=u256 + b"a")
    big = bytes((i * 7 + 3) % 256 for i in range(12288))
    add("payload of 12,288 bytes (16,384 characters)", "ok", jws(H, payload=big))
    # A payload of more than 16,384 characters is also a JSON string of more than 16,384
    # bytes, which the JSON subset refuses: the body is unreadable before row 4 reads it.
    add("payload of 12,289 bytes (16,386 characters)", "unreadable", jws(H, payload=big + b"x"))
    add("payload of 16,385 characters", "unreadable", envelope(P, b"A" * 16385, S0))

    # ---- Row 5: wrongurl
    for label, u in (("with a port", b"https://ca.test:443/acme/new-account"), ("another path", b"https://ca.test/acme/new-acct"),
                     ("a trailing slash", URL + b"/"), ("upper-case scheme", b"HTTPS://ca.test/acme/new-account"),
                     ("upper-case host", b"https://CA.test/acme/new-account"), ("http", b"http://ca.test/acme/new-account"),
                     ("empty", b"")):
        add("url %s" % label, "wrongurl", jws(header(pub=k1.pub, url=u)))

    # ---- Rows 6 and 7: wrongform, noaccount
    add("kid in MODE jwk", "wrongform", jws(HK), kid=KID, pk=k1.pub)
    add("jwk in MODE kid", "wrongform", base, mode="kid", kid=KID, pk=k1.pub)
    add("unknown kid", "noaccount", jws(header(kid=KID + b"2")), mode="kid", kid=KID, pk=k1.pub)
    add("kid with no account (- -)", "noaccount", jws(HK), mode="kid")
    add("kid differing in case", "noaccount", jws(header(kid=KID.upper())), mode="kid", kid=KID, pk=k1.pub)

    # ---- Row 8: logfull; row 9: badsig
    add("FILL 255", "ok", base, fill=255)
    add("FILL 256", "logfull", base, fill=256)
    for label, mut in (("bit 0 of byte 0", lambda s: bytes([s[0] ^ 1]) + s[1:]),
                       ("bit 7 of byte 1,654", lambda s: s[:1654] + bytes([s[1654] ^ 0x80]) + s[1655:]),
                       ("bit 3 of the last byte", lambda s: s[:-1] + bytes([s[-1] ^ 8]))):
        add("signature with %s flipped" % label, "badsig", jws(H, mut=mut))
        add("signature with %s flipped, FILL 255" % label, "badsig", jws(H, mut=mut), fill=255)
    add("signature by another key", "badsig", jws(H, key=k2))
    add("signature over another payload", "badsig", jws(H, signed_payload=b'{"other":true}'))
    add("kid: signature by another key than the account's", "badsig", jws(HK), mode="kid", kid=KID, pk=k2.pub)
    # The re-serialization check: a signature over the canonical header bytes does not verify
    # a header that says the same in other bytes.
    add("whitespace header with the canonical header's signature", "badsig", jws(header(pub=k1.pub, ws=b" "), signed_h=H))
    add("reordered header with the canonical header's signature", "badsig",
        jws(header(pub=k1.pub, order=[b"nonce", b"alg", b"url", b"jwk"]), signed_h=H))

    # ---- Adjacent rows: two defects, the earlier row wins
    big_bad = jws(header(pub=k1.pub, alg=jstr("ES256")))
    add("rows 1+2: body of 32,769 bytes and alg ES256", "unreadable", b"{" + b" " * (J.MAX_BODY + 1 - len(big_bad)) + big_bad[1:])
    add("rows 1+2: duplicate in the header and alg ES256", "unreadable", jws(header(pub=k1.pub, alg=jstr("ES256"), extra=[(b"url", jstr(URL))])))
    add("rows 2+3: alg ES256 and a jwk with priv", "badalg", jws(header(alg=jstr("ES256"), extra=[(b"jwk", jwk(k1.pub)[:-1] + b',"priv":"AAAA"}')])))
    add("rows 3+4: pub of 1,951 bytes and typ in the header", "badkey", jws(header(jwk_json=jwk(k1.pub[:-1]), extra=[(b"typ", jstr("JWT"))])))
    add("rows 3+4: jwk with priv and kid too", "badkey", jws(header(jwk_json=jwk(k1.pub)[:-1] + b',"priv":"AAAA"}', kid=KID)))
    add("rows 3+4: jwk with priv and an envelope header member", "badkey",
        jws(header(jwk_json=jwk(k1.pub)[:-1] + b',"priv":"AAAA"}'), env=lambda p, q, s: envelope(p, q, s, extra=[(b"header", b"{}")])))
    add("rows 4+5: envelope header member and a wrong url", "malformed",
        jws(header(pub=k1.pub, url=URL + b"/"), env=lambda p, q, s: envelope(p, q, s, extra=[(b"header", b"{}")])))
    add("rows 4+5: url of 257 bytes and wrong", "malformed", jws(header(pub=k1.pub, url=u256 + b"a")))
    add("rows 5+6: wrong url and kid in MODE jwk", "wrongurl", jws(header(kid=KID, url=URL + b"/")), kid=KID, pk=k1.pub)
    add("rows 5+6: wrong url and jwk in MODE kid", "wrongurl", jws(header(pub=k1.pub, url=URL + b"/")), mode="kid", kid=KID, pk=k1.pub)
    add("rows 6+7: unknown kid in MODE jwk", "wrongform", jws(header(kid=KID + b"2")), kid=KID, pk=k1.pub)
    add("rows 7+8: unknown kid at FILL 256", "noaccount", jws(header(kid=KID + b"2")), mode="kid", kid=KID, pk=k1.pub, fill=256)
    add("rows 8+9: a flipped signature at FILL 256", "logfull", jws(H, mut=lambda s: bytes([s[0] ^ 1]) + s[1:]), fill=256)

    # ---- Random mutants (seed SEED, default 1): of whole bodies, and of headers re-signed over the
    # mutated bytes (so that rows 1-7 and ok are reached); the reference alone decides these.
    rng = random.Random(SEED)
    alphabet = b'"\\ {}[],:AZaz09-_=+/.' + bytes([0, 0x1F, 0x7F, 0x80, 0xC3, 0xFF])

    def mutate(b):
        b = bytearray(b)
        for _ in range(rng.choice([1, 1, 2, 3])):
            op, i = rng.randrange(4), rng.randrange(len(b) + 1)
            if op == 0 and i < len(b):
                b[i] ^= 1 << rng.randrange(8)
            elif op == 1 and i < len(b):
                del b[i]
            elif op == 2:
                b[i:i] = bytes([rng.choice(alphabet)])
            else:
                j = rng.randrange(len(b) + 1)
                b[i:i] = b[min(i, j):max(i, j)][:40]
        return bytes(b)

    oks = [c for c in cases if c.want == "ok" and len(c.body) < 12000]
    for n in range(MUTANTS):
        c = rng.choice(oks)
        cases.append(Case("mutant body %d of %r" % (n, c.label), None, mutate(c.body), c.url, c.mode, c.kid, c.pk, c.fill))
    for n in range(MUTANTS):
        kid_form = rng.random() < 0.3
        hb = mutate(HK if kid_form else H)
        if kid_form:
            cases.append(Case("mutant kid header %d" % n, None, jws(hb), mode="kid", kid=KID, pk=k1.pub))
        else:
            cases.append(Case("mutant jwk header %d" % n, None, jws(hb)))

    # Every written case again at FILL 256 (those not already there): rows 1-7 keep their
    # answer, the rest is logfull, and the log is unchanged (LOGLEN 256) in every case.
    written = [c for c in cases if c.want is not None]
    for c in list(written):
        if c.fill != 256:
            want = c.want if c.want in ("unreadable", "badalg", "badkey", "malformed", "wrongurl", "wrongform", "noaccount") else "logfull"
            cases.append(Case(c.label + " (again at FILL 256)", want, c.body, c.url, c.mode, c.kid, c.pk, 256))

    # ---- The reference's verdict, which must agree with the row each case expects
    def sig_ok(pub, msg, sig):
        return J.openssl_verify(tmp.name, pub, msg, sig)

    expected, mutant_rows = [], {}
    for c in cases:
        counts["cases"] += 1
        ans, row = J.verdict(c.body, c.url, c.mode, c.kid, c.pk, c.fill, sig_ok)
        if c.want is None:
            mutant_rows[row] = mutant_rows.get(row, 0) + 1
        section["reference"] += 1
        check(c.want is None or row == c.want, "reference: %s: the documents give %s, the case expects %s" % (c.label, row, c.want))
        expected.append((ans, J.nonce_answer(c.body)))

    # ---- The reference's JSON parser against the driver's `json` command
    docs = []
    for c in cases:
        docs.append(c.body)
        r = J.protected_of(c.body) if len(c.body) <= J.MAX_BODY else None
        if r is not None:
            docs.append(J.ub64u(r[1]))
    docs = list(dict.fromkeys(d for d in docs if len(d) <= J.MAX_BODY))
    got = J.answers(["json %s" % hx(d) for d in docs])
    counts["requests"] += len(docs)
    for d, a in zip(docs, got):
        section["json"] += 1
        try:
            J.parse(d)
            mine = True
        except J.Refused:
            mine = False
        check(mine == (a != "invalid"), "json subset: the reference %s, the driver answers %s, on %r"
              % ("accepts" if mine else "refuses", a[:20], d[:80]))

    # ---- The driver: every case through jwsverify, and every case's body through jwsnonce
    lines = [J.verify_line(c.fill, c.body, c.url, c.mode, c.kid, c.pk) for c in cases]
    got = J.answers(lines)
    counts["requests"] += len(lines)
    for c, (ans, _), g in zip(cases, expected, got):
        section["jwsverify"] += 1
        check(g == ans, "jwsverify: %s: want %s, got %s" % (c.label, ans[:90], g[:90]))
    got = J.answers(["jwsnonce " + hx(c.body) for c in cases])
    counts["requests"] += len(cases)
    for c, (_, nonce), g in zip(cases, expected, got):
        section["jwsnonce"] += 1
        check(g == nonce, "jwsnonce: %s: want %s, got %s" % (c.label, nonce[:60], g[:60]))

    # Every section must have completed its expected number of checks.
    want = {"reference": len(cases), "json": len(docs), "jwsverify": len(cases), "jwsnonce": len(cases)}
    for name, n in want.items():
        check(section[name] == n, "section %s completed %d checks, expected %d" % (name, section[name], n))

    rows = {}
    for c in cases:
        if c.want is not None:
            rows[c.want] = rows.get(c.want, 0) + 1
    n_written = sum(rows.values())
    print("written cases by row (%d, of which %d at FILL 256): " % (n_written, sum(1 for c in cases if c.want is not None and c.fill == 256))
          + ", ".join("%s %d" % kv for kv in sorted(rows.items())))
    print("%d mutants by the reference's row: " % (2 * MUTANTS) + ", ".join("%s %d" % kv for kv in sorted(mutant_rows.items())))
    print("sections: " + ", ".join("%s %d/%d" % (k, section[k], want[k]) for k in want))
    print("jws (seed %d): %d cases, %d checks, %d driver requests, %d failures"
          % (SEED, counts["cases"], counts["checks"], counts["requests"], len(failures)))
    tmp.cleanup()
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
