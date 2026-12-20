"""Helpers for tests/jws.py and tests/interop.py: the driver, JSON text written by hand, the
envelope and header builders, signers (the driver's account keys through `jwssignraw`, and
OpenSSL's ML-DSA-65), and a reference verdict for `jwsverify` and `jwsnonce`, written here from
docs/PLAN.md §3.4 and tasks/WAVE2.md ("The refusal order of `jwsverify`"), independent of the code.

The binary is bazel-bin/cli/josecli, or $JOSECLI.
"""

import base64
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.environ.get("JOSECLI") or os.path.join(os.path.dirname(HERE), "bazel-bin", "cli", "josecli")

ALG = "ML-DSA-65"
PUB_LEN, SIG_LEN = 1952, 3309
MAX_BODY, MAX_PROTECTED_CHARS, MAX_HEADER, MAX_URL = 32768, 5462, 4096, 256
MAX_PAYLOAD_CHARS = 16384
LOG_LIMIT = 256
# The SubjectPublicKeyInfo of an ML-DSA-65 key (RFC 9881), before its 1,952 raw bytes.
SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


# ---- The driver

def hx(b):
    return b.hex() if b else "-"


def run(lines):
    """Sends the requests in one process. Returns (exit status, answers)."""
    data = "".join(l + "\n" for l in lines).encode()
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    return p.returncode, p.stdout.decode(errors="replace").split("\n")[:-1]


def answers(lines):
    """Answers to well-formed requests, one each; raises if the driver refuses the batch."""
    if not lines:
        return []
    status, out = run(lines)
    if status != 0 or len(out) != len(lines):
        raise SystemExit("driver exited %d after %d of %d answers (first request: %s)"
                         % (status, len(out), len(lines), lines[0][:120]))
    return out


def require(*lines):
    """Every command of a conformance test is mandatory: each request must get exactly one
    answer with exit status 0. A missing command (exit 2, no answer) or any other driver failure
    is fatal: the test stops with exit status 1 and says which, and never counts it as skipped."""
    for line in lines:
        status, out = run([line])
        if status != 0 or len(out) != 1:
            raise SystemExit("FATAL: the driver does not answer `%s` (exit %d, %d answers): a mandatory "
                             "command is missing or failed" % (line.split(" ")[0], status, len(out)))


# ---- base64url

URL_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def ub64u(s):
    """The bytes of canonical unpadded base64url s, or None (RFC 4648 §5 and §3.5)."""
    if any(c not in URL_ALPHABET for c in s) or len(s) % 4 == 1:
        return None
    b = base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))
    return b if b64u(b) == s else None


# ---- JSON text, written by hand so that duplicates, order, escapes and whitespace are ours

def jstr(b):
    """A JSON string for the bytes (UTF-8 text), with minimal escaping."""
    if isinstance(b, str):
        b = b.encode()
    out = bytearray(b'"')
    for c in b:
        if c == 0x22:
            out += b'\\"'
        elif c == 0x5C:
            out += b"\\\\"
        elif c < 0x20:
            out += b"\\u%04x" % c
        else:
            out.append(c)
    return bytes(out + b'"')


def obj(members, ws=b""):
    """An object from (name, raw JSON value) pairs, in order, duplicates kept. A name is bytes
    written as a string, or a raw name (starting with `"`) used as it is."""
    parts = []
    for name, value in members:
        n = name if name.startswith(b'"') else jstr(name)
        parts.append(ws + n + ws + b":" + ws + value)
    return b"{" + b",".join(parts) + ws + b"}"


def jwk(pub, members=None):
    """The AKP JWK of RFC 9964 §2, members kty, alg, pub unless given."""
    if members is None:
        members = [(b"kty", jstr("AKP")), (b"alg", jstr(ALG)), (b"pub", jstr(b64u(pub)))]
    return obj(members)


def header(nonce=b"nonce-1", url=b"https://ca.test/acme/new-account", pub=None, kid=None,
           alg=None, extra=(), order=None, drop=(), ws=b"", jwk_json=None):
    """Protected header JSON bytes: alg, nonce, url, then jwk and/or kid. The jwk is `jwk(pub)`
    for raw public-key bytes `pub` (always encoded, whatever its first byte), or the serialized
    JSON `jwk_json` used as it is; never both. `alg` is a raw JSON value (default the string
    ML-DSA-65); `extra` adds raw members; `order` permutes the member names; `drop` removes
    members by name."""
    assert pub is None or jwk_json is None
    m = [(b"alg", jstr(ALG) if alg is None else alg), (b"nonce", jstr(nonce)), (b"url", jstr(url))]
    if pub is not None:
        m.append((b"jwk", jwk(pub)))
    if jwk_json is not None:
        m.append((b"jwk", jwk_json))
    if kid is not None:
        m.append((b"kid", jstr(kid)))
    m += list(extra)
    m = [x for x in m if x[0] not in drop]
    if order is not None:
        by = {n: v for n, v in m}
        m = [(n, by[n]) for n in order]
    return obj(m, ws)


def envelope(p, q, s, extra=(), order=None, drop=(), raw=None):
    """The flattened JWS body: protected, payload, signature as JSON strings of the base64url
    texts p, q, s (bytes), or raw JSON values from `raw` (a dict name → value)."""
    raw = raw or {}
    m = [(b"protected", raw.get(b"protected", jstr(p))), (b"payload", raw.get(b"payload", jstr(q))),
         (b"signature", raw.get(b"signature", jstr(s)))]
    m += list(extra)
    m = [x for x in m if x[0] not in drop]
    if order is not None:
        by = {n: v for n, v in m}
        m = [(n, by[n]) for n in order]
    return obj(m)


# ---- Signers

class OpenSSLKey:
    """An ML-DSA-65 key made by `openssl genpkey`, in a private temporary directory."""

    def __init__(self, tmp, name):
        self.dir = tmp
        self.pem = os.path.join(tmp, name + ".pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", self.pem], check=True,
                       capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        assert der[:len(SPKI_PREFIX)] == SPKI_PREFIX and len(der) == len(SPKI_PREFIX) + PUB_LEN, len(der)
        self.pub = der[len(SPKI_PREFIX):]
        self.n = 0

    def sign(self, msg):
        """Pure ML-DSA-65 over the exact bytes, empty context (`pkeyutl -rawin`)."""
        self.n += 1
        m = os.path.join(self.dir, "m%d" % self.n)
        s = m + ".sig"
        with open(m, "wb") as f:
            f.write(msg)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.pem, "-rawin", "-in", m, "-out", s],
                       check=True, capture_output=True)
        with open(s, "rb") as f:
            sig = f.read()
        assert len(sig) == SIG_LEN
        return sig

    def sign_many(self, pqs):
        return [self.sign(p + b"." + q) for p, q in pqs]

    def sign_pq(self, p, q):
        return self.sign(p + b"." + q)


class DriverKey:
    """The driver's fixture account key NAME (`jwskey`), signing through `jwssignraw` (the I1
    wrapper `sig::sign_jws` on exactly P and Q). NAME and RNDNAME are hex-digit names."""

    def __init__(self, name):
        self.name = name
        self.pub = bytes.fromhex(answers(["jwskey " + name])[0])
        assert len(self.pub) == PUB_LEN

    def sign_many(self, pqs):
        lines = ["jwssignraw %s %s %s %s" % (self.name, "%s%04x" % (self.name, i), hx(p), hx(q))
                 for i, (p, q) in enumerate(pqs)]
        out = answers(lines)
        sigs = []
        for a in out:
            if a == "signerror":
                raise SystemExit("jwssignraw answered signerror")
            sigs.append(bytes.fromhex(a))
            assert len(sigs[-1]) == SIG_LEN
        return sigs

    def sign_pq(self, p, q):
        self.n = getattr(self, "n", 0) + 1
        a = answers(["jwssignraw %s %s%04x %s %s" % (self.name, self.name, self.n, hx(p), hx(q))])[0]
        if a == "signerror":
            raise SystemExit("jwssignraw answered signerror")
        return bytes.fromhex(a)


def openssl_verify(tmp, pub, msg, sig):
    """OpenSSL's verdict on (pub, msg, sig), the public key given as its SPKI DER."""
    k, m, s = (os.path.join(tmp, x) for x in ("v.der", "v.msg", "v.sig"))
    for path, data in ((k, SPKI_PREFIX + pub), (m, msg), (s, sig)):
        with open(path, "wb") as f:
            f.write(data)
    p = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", k, "-keyform", "DER", "-rawin",
                        "-in", m, "-sigfile", s], capture_output=True)
    return p.returncode == 0


def private_dir():
    return tempfile.TemporaryDirectory(prefix="jws-")


# ---- The reference: the bounded JSON subset (docs/PLAN.md §3.3), written here

MAX_DEPTH, MAX_MEMBERS, MAX_ITEMS, MAX_VALUES, MAX_STRING = 4, 16, 16, 64, 16384


class Refused(Exception):
    pass


class Text(bytes):
    pass


class Obj(list):
    """An object: (name bytes, value) pairs in order."""


def parse(doc):
    """The value of a document in the subset (objects as Obj, strings as Text, arrays as lists,
    True, False, None), or Refused."""
    st = {"i": 0, "values": 0}

    def ws():
        while st["i"] < len(doc) and doc[st["i"]] in b" \t\n\r":
            st["i"] += 1

    def peek():
        if st["i"] >= len(doc):
            raise Refused("end")
        return doc[st["i"]]

    def utf8(i):
        """The length of the well-formed UTF-8 sequence at i (RFC 3629), or Refused."""
        c = doc[i]
        if c < 0x80:
            return 1
        if 0xC2 <= c <= 0xDF:
            n, lo, hi = 2, 0x80, 0xBF
        elif c == 0xE0:
            n, lo, hi = 3, 0xA0, 0xBF
        elif 0xE1 <= c <= 0xEC or 0xEE <= c <= 0xEF:
            n, lo, hi = 3, 0x80, 0xBF
        elif c == 0xED:
            n, lo, hi = 3, 0x80, 0x9F
        elif c == 0xF0:
            n, lo, hi = 4, 0x90, 0xBF
        elif 0xF1 <= c <= 0xF3:
            n, lo, hi = 4, 0x80, 0xBF
        elif c == 0xF4:
            n, lo, hi = 4, 0x80, 0x8F
        else:
            raise Refused("utf8")
        if i + n > len(doc) or not lo <= doc[i + 1] <= hi or any(not 0x80 <= doc[i + k] <= 0xBF for k in range(2, n)):
            raise Refused("utf8")
        return n

    def hex4():
        h = doc[st["i"]:st["i"] + 4]
        if len(h) != 4 or any(c not in b"0123456789abcdefABCDEF" for c in h):
            raise Refused("\\u")
        st["i"] += 4
        return int(h, 16)

    def string():
        st["i"] += 1  # the opening quote
        out = bytearray()
        while True:
            c = peek()
            if c == 0x22:
                st["i"] += 1
                break
            if c < 0x20:
                raise Refused("control")
            if c == 0x5C:
                st["i"] += 1
                e = peek()
                st["i"] += 1
                simple = {0x22: b'"', 0x5C: b"\\", 0x2F: b"/", 0x62: b"\b", 0x66: b"\f", 0x6E: b"\n",
                          0x72: b"\r", 0x74: b"\t"}
                if e in simple:
                    out += simple[e]
                elif e == 0x75:
                    u = hex4()
                    if 0xD800 <= u <= 0xDBFF:
                        if doc[st["i"]:st["i"] + 2] != b"\\u":
                            raise Refused("lone high surrogate")
                        st["i"] += 2
                        lo = hex4()
                        if not 0xDC00 <= lo <= 0xDFFF:
                            raise Refused("bad low surrogate")
                        u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                    elif 0xDC00 <= u <= 0xDFFF:
                        raise Refused("lone low surrogate")
                    out += chr(u).encode()
                else:
                    raise Refused("escape")
            else:
                n = utf8(st["i"])
                out += doc[st["i"]:st["i"] + n]
                st["i"] += n
        if len(out) > MAX_STRING:
            raise Refused("string too long")
        return Text(bytes(out))

    def value(depth):
        st["values"] += 1
        if st["values"] > MAX_VALUES:
            raise Refused("values")
        c = peek()
        if c == 0x22:
            return string()
        for word, v in ((b"true", True), (b"false", False), (b"null", None)):
            if doc[st["i"]:st["i"] + len(word)] == word:
                st["i"] += len(word)
                return v
        if c not in b"{[":
            raise Refused("value")
        if depth < 1:
            raise Refused("depth")
        st["i"] += 1
        ws()
        close = b"}" if c == 0x7B else b"]"
        items = Obj() if c == 0x7B else []
        if peek() == close[0]:
            st["i"] += 1
            return items
        while True:
            if c == 0x7B:
                if peek() != 0x22:
                    raise Refused("name")
                name = string()
                if any(n == name for n, _ in items):
                    raise Refused("duplicate")
                ws()
                if peek() != 0x3A:
                    raise Refused(":")
                st["i"] += 1
                ws()
                items.append((bytes(name), value(depth - 1)))
                if len(items) > MAX_MEMBERS:
                    raise Refused("members")
            else:
                items.append(value(depth - 1))
                if len(items) > MAX_ITEMS:
                    raise Refused("items")
            ws()
            d = peek()
            st["i"] += 1
            if d == close[0]:
                return items
            if d != 0x2C:
                raise Refused(",")
            ws()

    try:
        ws()
        v = value(MAX_DEPTH)
        ws()
        if st["i"] != len(doc):
            raise Refused("trailing")
        return v
    except IndexError:
        raise Refused("end")


def member(o, name):
    for n, v in o:
        if n == name:
            return v
    return KeyError


# ---- The reference verdict

def protected_of(body):
    """(P, header) when the body passes row 1, else None: the `unreadable` conditions."""
    if len(body) > MAX_BODY:
        return None
    try:
        env = parse(body)
    except Refused:
        return None
    if not isinstance(env, Obj):
        return None
    p = member(env, b"protected")
    if not isinstance(p, Text) or len(p) > MAX_PROTECTED_CHARS:
        return None
    hb = ub64u(bytes(p))
    if hb is None or len(hb) > MAX_HEADER:
        return None
    try:
        h = parse(hb)
    except Refused:
        return None
    if not isinstance(h, Obj):
        return None
    return env, bytes(p), h


def nonce_answer(body):
    """`jwsnonce`: unparseable exactly when the body is unreadable; else the header's nonce."""
    r = protected_of(body)
    if r is None:
        return "unparseable"
    n = member(r[2], b"nonce")
    if n is KeyError:
        return "missing"
    if not isinstance(n, Text):
        return "nottext"
    return "nonce " + hx(bytes(n))


def good_jwk(v):
    if not isinstance(v, Obj) or sorted(n for n, _ in v) != [b"alg", b"kty", b"pub"]:
        return None
    if member(v, b"kty") != b"AKP" or not isinstance(member(v, b"kty"), Text):
        return None
    if member(v, b"alg") != ALG.encode() or not isinstance(member(v, b"alg"), Text):
        return None
    pub = member(v, b"pub")
    if not isinstance(pub, Text):
        return None
    raw = ub64u(bytes(pub))
    return raw if raw is not None and len(raw) == PUB_LEN else None


def verdict(body, url, mode, kid, pk, fill, sig_ok):
    """The expected answer of `jwsverify FILL BODY URL MODE KID PK`, following the refusal
    order. `sig_ok(pub, msg, sig)` decides row 9. Returns (answer, row name)."""
    def err(name, loglen=fill):
        return "%s %d" % (name, loglen), name

    r = protected_of(body)
    if r is None:
        return err("unreadable")
    env, p, h = r
    alg = member(h, b"alg")
    if not isinstance(alg, Text) or alg != ALG.encode():
        return err("badalg")
    jwk_v = member(h, b"jwk")
    jwk_pub = None
    if jwk_v is not KeyError:
        jwk_pub = good_jwk(jwk_v)
        if jwk_pub is None:
            return err("badkey")
    names = sorted(n for n, _ in env)
    hnames = set(n for n, _ in h)
    q, s = member(env, b"payload"), member(env, b"signature")
    nonce, u, k = member(h, b"nonce"), member(h, b"url"), member(h, b"kid")
    if (names != [b"payload", b"protected", b"signature"] or not isinstance(q, Text) or not isinstance(s, Text)
            or len(h) != 4 or not {b"alg", b"nonce", b"url"} <= hnames
            or len(hnames & {b"jwk", b"kid"}) != 1
            or not isinstance(nonce, Text) or not isinstance(u, Text) or (k is not KeyError and not isinstance(k, Text))
            or len(u) > MAX_URL
            or len(q) > MAX_PAYLOAD_CHARS or ub64u(bytes(q)) is None
            or ub64u(bytes(s)) is None or len(ub64u(bytes(s))) != SIG_LEN):
        return err("malformed")
    if bytes(u) != url:
        return err("wrongurl")
    if (mode == "jwk") != (jwk_v is not KeyError):
        return err("wrongform")
    if mode == "kid" and (kid is None or bytes(k) != kid):
        return err("noaccount")
    if fill >= LOG_LIMIT:
        return err("logfull")
    pub = jwk_pub if mode == "jwk" else pk
    payload = ub64u(bytes(q))
    if not sig_ok(pub, p + b"." + bytes(q), ub64u(bytes(s))):
        return err("badsig", fill + 1)
    head = "ok jwk %s" % hx(pub) if mode == "jwk" else "ok kid %s" % hx(bytes(k))
    return "%s %s %s %s %d %d" % (head, hx(bytes(nonce)), hx(bytes(u)), hx(payload), fill, fill + 1), "ok"


def verify_line(fill, body, url, mode, kid, pk):
    return "jwsverify %d %s %s %s %s %s" % (fill, hx(body), hx(url), mode, hx(kid) if kid is not None else "-",
                                           hx(pk) if pk is not None else "-")
