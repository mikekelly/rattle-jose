"""Tests of jose_sign (the client's JWS) through the driver: `jwskey`, `jwssignraw`, `jwssign`.

Run from the repository root after `tools/b build //cli:josecli`:
    python3 -I tests/sign.py            (JOSECLI=path overrides the driver)

1. Every body that `jwssign` gives is checked with Python alone: the exact text
   {"protected":"P","payload":"Q","signature":"S"}; P, Q and S canonical unpadded base64url;
   P decodes to exactly the header that the profile fixes (members alg, nonce, url, jwk|kid in
   that order, no whitespace, strings escaped minimally), which `json` reads back as the inputs;
   Q decodes to the payload; S to 3,309 bytes; S equals `jwssignraw` on the same key, randomness,
   P and Q (so P ‖ "." ‖ Q is what was signed), and `i1verifyjws` accepts it.
2. Every refusal on both sides of its bound: nonce, url and kid of 256 and 257 bytes; payload of
   12,288 and 12,289 bytes; a header of 4,096 and 4,097 bytes; texts that are not UTF-8.
3. Random inputs (seed 5), including quotes, backslashes, control bytes and multi-byte text.
"""

import base64
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BINARY = os.environ.get("JOSECLI") or os.path.join(HERE, "..", "bazel-bin", "cli", "josecli")

MAX_TEXT, MAX_PAYLOAD, MAX_HEADER = 256, 12288, 4096


def hx(b):
    return b.hex() if b else "-"


def run(lines):
    proc = subprocess.run([BINARY], input="".join(l + "\n" for l in lines).encode(), capture_output=True)
    out = proc.stdout.decode().splitlines()
    if proc.returncode != 0 or len(out) != len(lines):
        raise SystemExit("FAIL: driver status %d, %d answers for %d requests; stderr %r"
                         % (proc.returncode, len(out), len(lines), proc.stderr[:300]))
    return out


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def unb64(s):
    """Canonical unpadded base64url, or None."""
    if any(c not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in s):
        return None
    if len(s) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))
    return raw if b64(raw) == s else None


def written(s):
    out = bytearray(b'"')
    for c in s:
        if c in (0x22, 0x5C):
            out += b"\\" + bytes([c])
        elif c < 0x20:
            out += b"\\u00%02x" % c
        else:
            out.append(c)
    return bytes(out + b'"')


def header(pub, nonce, url, kid):
    h = b'{"alg":"ML-DSA-65","nonce":' + written(nonce) + b',"url":' + written(url)
    if kid is None:
        return h + b',"jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"' + b64(pub) + b'"}}'
    return h + b',"kid":' + written(kid) + b"}"


def text_ok(s):
    try:
        s.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(s) <= MAX_TEXT


def admissible(pub, nonce, url, kid, payload):
    return (text_ok(nonce) and text_ok(url) and (kid is None or text_ok(kid))
            and len(payload) <= MAX_PAYLOAD and len(header(pub, nonce, url, kid)) <= MAX_HEADER)


def request(name, rnd, nonce, url, kid, payload):
    form = "jwk" if kid is None else "kid:" + hx(kid)
    return "jwssign %s %s %s %s %s %s" % (name, rnd, hx(nonce), hx(url), form, hx(payload))


class Checker:
    def __init__(self):
        self.failures = 0
        self.checks = 0
        self.keys = {}

    def fail(self, msg):
        self.failures += 1
        if self.failures <= 20:
            print("  FAIL " + msg)

    def key(self, name):
        if name not in self.keys:
            (k,) = run(["jwskey " + name])
            self.keys[name] = bytes.fromhex(k)
        return self.keys[name]

    def cases(self, cases):
        """cases: (name, rnd, nonce, url, kid, payload). Signs each, checks body or refusal."""
        out = run([request(*c) for c in cases])
        raws, verifies = [], []
        signed = []
        for c, o in zip(cases, out):
            name, rnd, nonce, url, kid, payload = c
            pub = self.key(name)
            self.checks += 1
            want_ok = admissible(pub, nonce, url, kid, payload)
            if not want_ok:
                if o != "refused":
                    self.fail("%r: wanted refused, got %s" % (c[2:5], o[:40]))
                continue
            if o in ("refused", "logfull", "signerror"):
                self.fail("%r: wanted a body, got %s" % (c[2:5], o))
                continue
            body = bytes.fromhex(o)
            h = header(pub, nonce, url, kid)
            p, q = b64(h), b64(payload)
            prefix = b'{"protected":"' + p + b'","payload":"' + q + b'","signature":"'
            if not (body.startswith(prefix) and body.endswith(b'"}')):
                self.fail("%r: body not the profile's text: %r" % (c[2:5], body[:80]))
                continue
            s = body[len(prefix):-2]
            sig = unb64(s)
            if sig is None or len(sig) != 3309:
                self.fail("%r: signature not canonical base64url of 3,309 bytes" % (c[2:5],))
                continue
            env = json.loads(body.decode("ascii"), object_pairs_hook=lambda kv: kv)
            if [k for k, _ in env] != ["protected", "payload", "signature"]:
                self.fail("envelope members %r" % env)
            if unb64(p) != h or unb64(q) != payload:
                self.fail("P or Q does not decode to the header or payload")
            hdr = json.loads(h.decode("utf-8"), object_pairs_hook=lambda kv: kv)
            names = [k for k, _ in hdr]
            want_names = ["alg", "nonce", "url", "jwk" if kid is None else "kid"]
            if names != want_names:
                self.fail("header members %r" % names)
            d = dict(hdr)
            if d["alg"] != "ML-DSA-65" or d["nonce"].encode() != nonce or d["url"].encode() != url:
                self.fail("header values %r" % (hdr[:3],))
            if kid is None:
                jwk = d["jwk"]
                if jwk != [("kty", "AKP"), ("alg", "ML-DSA-65"), ("pub", b64(pub).decode())]:
                    self.fail("jwk %r" % (jwk,))
            elif d["kid"].encode() != kid:
                self.fail("kid %r" % d["kid"])
            raws.append("jwssignraw %s %s %s %s" % (name, rnd, hx(p), hx(q)))
            verifies.append("i1verifyjws %s %s %s %s" % (pub.hex(), hx(p), hx(q), sig.hex()))
            signed.append((c, sig))
        if raws:
            for (c, sig), r, v in zip(signed, run(raws), run(verifies)):
                if r != sig.hex():
                    self.fail("%r: jwssignraw on P, Q gives another signature" % (c[2:5],))
                if v != "true":
                    self.fail("%r: i1verifyjws answers %s" % (c[2:5], v))
        return len(signed)


def boundary_cases():
    n, u, k = b"nonce-1", b"https://example.test/acme/new-order", b"https://example.test/acme/acct/1"
    cases = []
    for size in (0, 1, 255, 256, 257, 300):
        cases.append(("alice", "r1", b"a" * size, u, k, b""))
        cases.append(("alice", "r1", n, b"u" * size, k, b""))
        cases.append(("alice", "r1", n, u, b"k" * size, b""))
    # 256 bytes of 2-byte characters (128) and of 3-byte (85 + 1): at the limit and over it
    cases.append(("alice", "r1", "é".encode() * 128, u, None, b""))
    cases.append(("alice", "r1", "é".encode() * 128 + b"a", u, None, b""))
    for size in (0, 1, 12287, 12288, 12289):
        cases.append(("alice", "r1", n, u, k, bytes(i % 256 for i in range(size))))
    # not UTF-8
    for bad in (b"\x80", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"a\xff", b"\xe2\x82"):
        cases.append(("alice", "r1", bad, u, k, b""))
        cases.append(("alice", "r1", n, bad, k, b""))
        cases.append(("alice", "r1", n, u, bad, b""))
    # escaping: quotes, backslashes, controls, DEL, multi-byte
    cases.append(("alice", "r1", b'"\\\x00\x1f\x7f', "€😀".encode(), b'"', b"{}"))
    return cases


def header_cases(pub):
    """A header of exactly 4,096 and 4,097 bytes (jwk form, texts of control bytes and letters)."""
    cases = []
    base = len(header(pub, b"", b"", None))
    for target in (MAX_HEADER - 1, MAX_HEADER, MAX_HEADER + 1):
        extra = target - base
        found = None
        for ctl_n in range(0, 257):
            for ctl_u in range(0, 257):
                rest = extra - 6 * (ctl_n + ctl_u)
                if rest < 0:
                    break
                an = min(256 - ctl_n, rest)
                au = rest - an
                if au <= 256 - ctl_u:
                    found = (b"\x01" * ctl_n + b"a" * an, b"\x01" * ctl_u + b"u" * au)
                    break
            if found:
                break
        nonce, url = found
        assert len(header(pub, nonce, url, None)) == target, target
        cases.append(("alice", "r2", nonce, url, None, b""))
    return cases


def random_cases(seed, count):
    rng = random.Random(seed)
    alphabet = [b"a", b"Z", b"0", b"-", b"/", b":", b'"', b"\\", b"\x00", b"\x01", b"\x1f", b" ", b"\x7f",
                "é".encode(), "€".encode(), "😀".encode(), b"\x80", b"\xff"]
    def text():
        return b"".join(rng.choice(alphabet) for _ in range(rng.choice([0, 1, 3, 10, 40])))
    cases = []
    for i in range(count):
        kid = None if rng.random() < 0.5 else text()
        payload = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 2, 3, 50, 1000])))
        cases.append((rng.choice(["alice", "bob"]), "r%d" % i, text(), text(), kid, payload))
    return cases


def main():
    c = Checker()
    k1, k2 = c.key("alice"), c.key("alice")
    (k3,) = run(["jwskey bob"])
    if len(k1) != 1952 or k1 != k2 or bytes.fromhex(k3) == k1:
        c.fail("jwskey: 1,952 bytes, the same for one name, different for two")
    signed = c.cases(boundary_cases())
    signed += c.cases(header_cases(c.key("alice")))
    signed += c.cases(random_cases(5, 300))
    print("sign: %d requests, %d bodies checked (each also against jwssignraw and i1verifyjws), %d failures"
          % (c.checks, signed, c.failures))
    if c.failures:
        raise SystemExit("FAIL: %d" % c.failures)
    print("PASS")


if __name__ == "__main__":
    main()
