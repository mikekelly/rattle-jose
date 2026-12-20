"""Tests of jose_json through the driver. `json HEX` answers `invalid`, or the document's events
split by single spaces: `{` BeginObj, `[` BeginArr, `}` Close, `n:HEX` Name, `t:HEX` Text (HEX
lowercase, empty for no bytes), `true`, `false`, `null`. `json-write HEX` answers the hex of
`write_text` of the bytes.

Run from the repository root after `tools/b build //cli:josecli`:
    python3 -I tests/json.py [bazel-bin/cli/josecli]

1. The twin's known answers (json/tools/kats.py's lists) and a written corpus of accepted and
   refused documents, in JSONTestSuite-style categories (written here, not copied).
2. Every limit on both sides of its boundary.
3. A differential test against an oracle built on Python's `json` module, on random documents in
   and just outside the subset (seeds 1 and 2): the oracle refuses numbers, duplicate names,
   lone surrogates and anything outside the limits, and builds the expected events itself.
4. `write_text`: its output against the escaping written here, and read back by `parse` as
   exactly the bytes, for random well-formed UTF-8 (and at the length limit); for other bytes,
   `parse` refuses it.
"""

import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "json", "tools"))
import kats  # noqa: E402  (the KAT lists of json/tools/kats.py)

BINARY = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "bazel-bin", "cli", "josecli")

MAX_DEPTH, MAX_MEMBERS, MAX_ITEMS, MAX_VALUES, MAX_STRING = 4, 16, 16, 64, 16384


# ---- The driver

def run(docs, command="json"):
    """Asks the driver about each document; returns its answers, one per document."""
    lines = "".join("%s %s\n" % (command, d.hex() if d else "-") for d in docs)
    proc = subprocess.run([BINARY], input=lines.encode(), capture_output=True)
    out = proc.stdout.decode().splitlines()
    if proc.returncode != 0 or len(out) != len(docs):
        raise SystemExit("FAIL: driver status %d, %d answers for %d requests; stderr %r"
                         % (proc.returncode, len(out), len(docs), proc.stderr[:300]))
    return out


# ---- The oracle

class Refused(Exception):
    pass


def refuse(*_):
    raise Refused("number or constant")


def pairs_hook(pairs):
    names = [k for k, _ in pairs]
    if len(set(names)) != len(names):
        raise Refused("duplicate name")
    return ("obj", pairs)


def show_bytes(b):
    return b.hex()


def oracle(doc):
    """The expected answer for `doc`, from Python's `json` and the profile's own checks."""
    try:
        text = doc.decode("utf-8")  # strict: no overlongs, no surrogates, nothing above 10FFFF
        value = json.loads(text, object_pairs_hook=pairs_hook, parse_int=refuse,
                           parse_float=refuse, parse_constant=refuse)
    except (UnicodeDecodeError, ValueError, Refused, RecursionError):
        return "invalid"
    events = []
    count = [0]

    def walk(v, depth_left):
        count[0] += 1
        if isinstance(v, tuple):
            if depth_left == 0 or len(v[1]) > MAX_MEMBERS:
                raise Refused("depth or members")
            events.append("{")
            for k, x in v[1]:
                events.append("n:" + name_bytes(k).hex())
                walk(x, depth_left - 1)
            events.append("}")
        elif isinstance(v, list):
            if depth_left == 0 or len(v) > MAX_ITEMS:
                raise Refused("depth or items")
            events.append("[")
            for x in v:
                walk(x, depth_left - 1)
            events.append("}")
        elif isinstance(v, str):
            events.append("t:" + name_bytes(v).hex())
        elif v is True:
            events.append("true")
        elif v is False:
            events.append("false")
        elif v is None:
            events.append("null")
        else:
            raise Refused("other")

    def name_bytes(s):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in s):
            raise Refused("lone surrogate")
        b = s.encode("utf-8")
        if len(b) > MAX_STRING:
            raise Refused("long string")
        return b

    try:
        walk(value, MAX_DEPTH)
    except Refused:
        return "invalid"
    if count[0] > MAX_VALUES:
        return "invalid"
    return " ".join(events)


# ---- Fixed cases

CORPUS_ACCEPT = [
    b'{"a":[]}', b'[{}]', b'[[],[]]', b'{"":""}', b'{"a":"","b":""}', b'["a","a"]',
    b'{"a":{"a":{}}}', b'[true]', b'[false]', b'[null]', b'"\\u0041"', b'"\\u00C9\\u00e9"',
    b'"\\u20ac"', b'"\xe2\x82\xac"', b'"\\uD834\\uDD1E"', b'"\xf0\x9d\x84\x9e"', b'"\\\\u0041"',
    b'"\xc2\x80"', b'"\xdf\xbf"', b'"\xe0\xa0\x80"', b'"\xed\x9f\xbf"', b'"\xee\x80\x80"',
    b'"\xef\xbf\xbf"', b'"\xf0\x90\x80\x80"', b'"\xf3\xbf\xbf\xbf"', b'"\xf4\x80\x80\x80"',
    b'"\\uE000"', b'"\\uDBFF\\uDFFF"', b'{"a" : "b" , "c" : "d"}', b'\n[\n]\n',
    b'"/"', b'" "', b'"\x7f"', b'"~"', b'{"\\u0000":""}', b'{"a":"","\\u0000a":""}',
    b'{"a\\"":"x","a":"y"}', b'{"\\u00e9":""}',
]

CORPUS_REFUSE = [
    # structure
    b'{', b'}', b'[', b']', b'{]', b'[}', b'{"a":}', b'{"a"::"b"}', b'{"a":"b"}}', b'[[]]]',
    b'{"a":"b" "c":"d"}', b'[,"a"]', b'[,]', b'{:"a"}', b'{"a",:"b"}', b'["a",,"b"]',
    b'["a"],', b',', b':', b'"', b'""""', b'{"a":"b",,"c":"d"}',
    # literals and numbers
    b'TRUE', b'nulll', b'fals', b'NaN', b'Infinity', b'-Infinity', b'0', b'[1]', b'[-1]',
    b'1e5', b'[0.5]', b'{"a":-0}', b'[01]', b'+1', b'.5',
    # whitespace outside RFC 8259 §2
    b'\x0c{}', b'{}\x0b', b'\xc2\xa0{}', b'\x00{}', b'{}\x00', b'\xe2\x80\x8b{}',
    # strings
    b'"\\u"', b'"\\u004"', b'"\\U0041"', b'"\\a"', b'"\\\'"', b'"\\ud800\\u0041"',
    b'"\\udbff"', b'"\\ud800\\"', b'"\\ud800\\u"', b'"\\ud800\\udbff"', b'"\t"', b'"\r"',
    b'"\x00"', b'"\\', b'"\\"', b"'a'",
    # UTF-8
    b'"\xc1\xbf"', b'"\xe0\x9f\xbf"', b'"\xf0\x8f\xbf\xbf"', b'"\xed\xbf\xbf"',
    b'"\xf4\x90\x80\x80"', b'"\xf8\x88\x80\x80\x80"', b'"\xff"', b'"\xfe"', b'"\xc2"',
    b'"\xe2\x82"', b'"\xf0\x9f\x98"', b'"\xc2\xc2"', b'"\x80\x80"', b'"\xbf"',
    b'\xff{}', b'{}\xff', b'{"\xff":""}',
    # duplicates after unescaping
    b'{"a":"","\\u0061":""}', b'{"\\/":"","/":""}', b'{"\\u00e9":"","\xc3\xa9":""}',
    b'{"\\ud83d\\ude00":"","\xf0\x9f\x98\x80":""}', b'{"x":{"a":"","a":""}}',
    b'[{"a":"","b":"","a":""}]',
]


def nest(depth, kind):
    if kind == "obj":
        return b'{"a":' * depth + b'null' + b'}' * depth if depth else b'null'
    return b'[' * depth + b']' * depth if depth else b'null'


def obj_n(n):
    return b'{' + b','.join(b'"m%d":true' % i for i in range(n)) + b'}'


def arr_n(n):
    return b'[' + b','.join([b'false'] * n) + b']'


def values_n(n):
    """A document of exactly n values (n >= 6): [[...],[...],[...],[...]] with nulls."""
    nulls = n - 5
    parts = [min(16, max(0, nulls - 16 * i)) for i in range(4)]
    assert sum(parts) == nulls
    return b'[' + b','.join(arr_n(k).replace(b'false', b'null') for k in parts) + b']'


def string_of(nbytes, unit=b'a'):
    return b'"' + unit * (nbytes // len(unit)) + b'"'


def limit_cases():
    """(name, document, accepted?) on both sides of each limit."""
    cases = []
    for d in range(0, 7):
        cases.append(("depth-obj-%d" % d, nest(d, "obj"), d <= MAX_DEPTH))
        cases.append(("depth-arr-%d" % d, nest(d, "arr"), d <= MAX_DEPTH))
    mixed4 = b'{"a":[{"b":["x"]}]}'
    mixed5 = b'{"a":[{"b":[{}]}]}'
    cases += [("depth-mixed-4", mixed4, True), ("depth-mixed-5", mixed5, False)]
    for n in (0, 1, 15, 16, 17, 20):
        cases.append(("members-%d" % n, obj_n(n), n <= MAX_MEMBERS))
        cases.append(("items-%d" % n, arr_n(n), n <= MAX_ITEMS))
    for n in (60, 63, 64, 65, 69):
        cases.append(("values-%d" % n, values_n(n), n <= MAX_VALUES))
    # 64 values made only of strings in nested arrays, and names that do not count
    cases.append(("names-do-not-count", b'[' + b','.join([obj_n(15)] * 3) + b',[' + b','.join([b'null'] * 14) + b']]', True))
    for n in (16383, 16384, 16385):
        ok = n <= MAX_STRING
        cases.append(("string-ascii-%d" % n, string_of(n), ok))
        cases.append(("name-ascii-%d" % n, b'{' + string_of(n) + b':null}', ok))
    # multi-byte characters at the boundary: 8192 two-byte characters is 16384 bytes
    cases.append(("string-2byte-16384", b'"' + '\u00e9'.encode() * 8192 + b'"', True))
    cases.append(("string-2byte-16386", b'"' + '\u00e9'.encode() * 8193 + b'"', False))
    cases.append(("string-4byte-16384", b'"' + '\U0001F600'.encode() * 4096 + b'"', True))
    cases.append(("string-4byte-16388", b'"' + '\U0001F600'.encode() * 4097 + b'"', False))
    # escapes count after unescaping: \u00e9 is 2 bytes, \n is one
    cases.append(("escaped-16384", b'"' + b'\\u00e9' * 8192 + b'"', True))
    cases.append(("escaped-16386", b'"' + b'\\u00e9' * 8193 + b'"', False))
    cases.append(("escaped-n-16384", b'"' + b'\\n' * 16384 + b'"', True))
    cases.append(("escaped-n-16385", b'"' + b'\\n' * 16385 + b'"', False))
    cases.append(("pairs-16384", b'"' + b'\\ud83d\\ude00' * 4096 + b'"', True))
    cases.append(("pairs-16388", b'"' + b'\\ud83d\\ude00' * 4097 + b'"', False))
    cases.append(("mixed-16384", b'"' + b'a' * 16382 + '\u00e9'.encode() + b'"', True))
    cases.append(("mixed-16385", b'"' + b'a' * 16383 + '\u00e9'.encode() + b'"', False))
    return cases


# ---- Random documents

def rand_string(rng):
    kind = rng.random()
    if kind < 0.3:
        s = "".join(rng.choice("ab\"\\/\n\t\u00e9\u20ac\U0001F600 \x00\x1f") for _ in range(rng.randint(0, 6)))
    elif kind < 0.4:
        s = rng.choice(["a", "b", "\u00e9"])
    else:
        s = "".join(rng.choice("abcxyz") for _ in range(rng.randint(0, 4)))
    return s


def rand_value(rng, depth):
    r = rng.random()
    if depth > 0 and r < 0.25:
        n = rng.choice([0, 1, 2, 3, rng.randint(0, 18)])
        names = [rand_string(rng) if rng.random() < 0.8 else "k" for _ in range(n)]
        return ("obj", [(k, rand_value(rng, depth - 1)) for k in names])
    if depth > 0 and r < 0.45:
        n = rng.choice([0, 1, 2, 3, rng.randint(0, 18)])
        return [rand_value(rng, depth - 1) for _ in range(n)]
    if r < 0.75:
        return rand_string(rng)
    return rng.choice([True, False, None])


def ws(rng):
    return "".join(rng.choice(" \t\n\r") for _ in range(rng.choice([0, 0, 0, 1, 2])))


def enc_string(s, rng):
    out = ['"']
    for ch in s:
        c = ord(ch)
        r = rng.random()
        if ch == '"' or ch == '\\':
            out.append('\\' + ch)
        elif c < 0x20:
            out.append(rng.choice(['\\u%04x' % c, '\\u%04X' % c]) if ch not in "\n\t" or r < 0.5
                       else {"\n": "\\n", "\t": "\\t"}[ch])
        elif r < 0.15:
            if c >= 0x10000:
                v = c - 0x10000
                out.append('\\u%04x\\u%04x' % (0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)))
            else:
                out.append(rng.choice(['\\u%04x', '\\u%04X']) % c)
        elif ch == '/' and r < 0.5:
            out.append('\\/')
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def serialize(v, rng):
    if isinstance(v, tuple):
        if not v[1]:
            return "{" + ws(rng) + "}"
        return "{" + ",".join(ws(rng) + enc_string(k, rng) + ws(rng) + ":" + ws(rng) + serialize(x, rng) + ws(rng)
                              for k, x in v[1]) + "}"
    if isinstance(v, list):
        if not v:
            return "[" + ws(rng) + "]"
        return "[" + ",".join(ws(rng) + serialize(x, rng) + ws(rng) for x in v) + "]"
    if isinstance(v, str):
        return enc_string(v, rng)
    return {True: "true", False: "false", None: "null"}[v]


MUTATIONS = [b'"', b'\\', b',', b':', b'{', b'}', b'[', b']', b' ', b'1', b'-', b'\x00', b'\x1f',
             b'\x7f', b'\x80', b'\xc0', b'\xed', b'\xf4', b'\xf5', b'\xff', b'u', b'\\u', b'\\ud800',
             b'\\udc00', b'n', b't', b'e']


def mutate(doc, rng):
    doc = bytearray(doc)
    for _ in range(rng.randint(1, 2)):
        op = rng.random()
        pos = rng.randint(0, len(doc))
        if op < 0.4 and doc:
            del doc[min(pos, len(doc) - 1)]
        elif op < 0.8:
            doc[pos:pos] = rng.choice(MUTATIONS)
        elif doc:
            doc[min(pos, len(doc) - 1)] = rng.randrange(256)
    return bytes(doc)


def random_docs(seed, count):
    rng = random.Random(seed)
    docs = []
    for _ in range(count):
        v = rand_value(rng, rng.choice([1, 2, 3, 4, 4, 5]))
        doc = (ws(rng) + serialize(v, rng) + ws(rng)).encode("utf-8", "surrogatepass")
        if rng.random() < 0.35:
            doc = mutate(doc, rng)
        docs.append(doc)
    return docs


# ---- write_text

def written(s):
    """write_text as the docs say: quotes; `"` and `\\` escaped; bytes below 20 as \\u00xx."""
    out = bytearray(b'"')
    for c in s:
        if c in (0x22, 0x5C):
            out += b'\\' + bytes([c])
        elif c < 0x20:
            out += b'\\u00%02x' % c
        else:
            out.append(c)
    return bytes(out + b'"')


def well_formed(s):
    try:
        s.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def write_cases():
    rng = random.Random(3)
    cases = [b"", b'"', b"\\", b"\x00", b"\x1f\x7f", "é😀€".encode(), b"\xc0\xaf", b"\xed\xa0\x80", b"\xff"]
    alphabet = ['a', '"', '\\', '\x00', '\x01', '\n', '\x1f', ' ', '\x7f', 'é', '€', '😀', '\uffff', '\U0010ffff']
    for _ in range(1500):
        cases.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12))).encode())
    for _ in range(300):
        cases.append(bytes(rng.randrange(256) for _ in range(rng.randint(1, 6))))
    cases += [b"a" * 16384, b"a" * 16385, b"\x00" * 16384, "é".encode() * 8192, "😀".encode() * 4097]
    return cases


def check_write():
    cases = write_cases()
    out = run(cases, "json-write")
    bad = 0
    texts = []
    for s, o in zip(cases, out):
        if o != written(s).hex():
            bad += 1
            print("  WRITE %r: got %s" % (s[:40], o[:80]))
        texts.append(bytes.fromhex(o))
    back = run(texts)
    for s, t, o in zip(cases, texts, back):
        want = "t:" + s.hex() if well_formed(s) and len(s) <= MAX_STRING else "invalid"
        if o != want or o != oracle(t):
            bad += 1
            print("  READ BACK %r: got %s" % (s[:40], o[:80]))
    print("write_text: %d strings written and read back, %d mismatches" % (len(cases), bad))
    return bad


# ---- Main

def check(label, docs, wanted):
    out = run(docs)
    bad = [(d, w, o) for d, w, o in zip(docs, wanted, out) if w != o]
    for d, w, o in bad[:10]:
        print("  MISMATCH %r\n    wanted %s\n    got    %s" % (d[:120], w[:200], o[:200]))
    print("%s: %d documents, %d mismatches" % (label, len(docs), len(bad)))
    return len(bad)


def main():
    failures = 0
    # 1. The KATs: their events come from kats.py's own json reading; refusals are `invalid`.
    docs = [d for _, d in kats.ACCEPT] + [d for _, d in kats.REFUSE]
    wanted = [oracle(d) for d in docs]
    for (name, d), w in zip(kats.ACCEPT, wanted):
        if w == "invalid":
            print("  ORACLE disagrees with an accepted KAT: %s" % name)
            failures += 1
    for (name, d), w in zip(kats.REFUSE, wanted[len(kats.ACCEPT):]):
        if w != "invalid":
            print("  ORACLE disagrees with a refused KAT: %s" % name)
            failures += 1
    failures += check("kats", docs, wanted)
    # 2. The corpus, with its expected verdicts written down, checked against the oracle too.
    corpus = [(d, True) for d in CORPUS_ACCEPT] + [(d, False) for d in CORPUS_REFUSE]
    for d, ok in corpus:
        if (oracle(d) != "invalid") != ok:
            print("  ORACLE disagrees with the corpus on %r" % d)
            failures += 1
    failures += check("corpus", [d for d, _ in corpus], [oracle(d) for d, _ in corpus])
    out = run([d for d, _ in corpus])
    wrong = [d for (d, ok), o in zip(corpus, out) if (o != "invalid") != ok]
    for d in wrong:
        print("  CORPUS verdict wrong on %r" % d)
    failures += len(wrong)
    # 3. Limits, both sides.
    cases = limit_cases()
    out = run([d for _, d, _ in cases])
    for (name, d, ok), o in zip(cases, out):
        if (o != "invalid") != ok or o != oracle(d):
            print("  LIMIT %s: wanted %s, got %s" % (name, "accepted" if ok else "invalid", o[:80]))
            failures += 1
    print("limits: %d cases" % len(cases))
    # 4. Differential, seeds 1 and 2.
    for seed in (1, 2):
        docs = random_docs(seed, 4000)
        wanted = [oracle(d) for d in docs]
        acc = sum(w != "invalid" for w in wanted)
        failures += check("random seed %d (%d accepted by the oracle)" % (seed, acc), docs, wanted)
    failures += check_write()
    if failures:
        raise SystemExit("FAIL: %d" % failures)
    print("PASS")


if __name__ == "__main__":
    main()
