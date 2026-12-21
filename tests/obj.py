"""Direct tests of jose_obj's `object` through the driver's `obj` command, against a Python
transliteration of the twin `obj/specs/Obj.antt` (`object`, `members`, `value`, `flat`, `skip`).

    python3 -I tests/obj.py [SEED]     # the binary: bazel-bin/cli/josecli, or $JOSECLI

The verifier reaches `object` only on event lists that `jose_json::parse` gives, and there a
member object with a non-string value and a flat object that reads it as one give the same
refusal, while events after the object's Close never occur. So the planted bugs `flat-any` and
`trailing` (tests/mutations_obj.py) were invisible to every other test. Here `obj` takes any
event list:

1. Written cases: member objects whose values are literals, arrays or objects (each `other`),
   flat objects of strings (`flat`), events after the object's Close (each `invalid`), lists
   that are not one object, and empty names and strings.
2. Documents: random documents of the JSON subset, parsed by the driver's `json`, whose events
   are then given to `obj`.
3. Random event lists, most of them starting with `{`, and one-event changes (an insertion, a
   deletion, a replacement, or events appended after the end) of well-formed ones.

Every answer must be exactly the twin's.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jwslib as J  # noqa: E402

# Events: ("{",) BeginObj, ("[",) BeginArr, ("}",) Close, ("n", b) Name, ("t", b) Text,
# ("true",), ("false",), ("null",).


def step(e):
    return 2 if e[0] in ("{", "[") else 0 if e[0] == "}" else 1


def kind(e):
    return {"t": 0, "{": 1, "[": 2, "true": 3, "false": 3, "null": 3}.get(e[0], 4)


def text_of(e):
    return e[1] if e[0] == "t" else None


def name_of(e):
    return e[1] if e[0] == "n" else None


def skip(d, es):
    i = 0
    while d > 0:
        if i == len(es):
            return None
        s = step(es[i])
        i += 1
        d += -1 if s == 0 else 1 if s == 2 else 0
    return es[i:]


def flat(acc, es):
    while True:
        if not es:
            return None
        if len(es) == 1:
            return (acc, []) if step(es[0]) == 0 else None
        if step(es[0]) == 0:
            return acc, es[1:]
        n, s = name_of(es[0]), text_of(es[1])
        if n is None or s is None:
            return None
        acc, es = acc + [(n, s)], es[2:]


def other(rest):
    return None if rest is None else (("other",), rest)


def value(es):
    if not es:
        return None
    e, rest = es[0], es[1:]
    k = kind(e)
    if k == 0:
        return ("text", e[1]), rest
    if k == 1:
        p = flat([], rest)
        return other(skip(1, rest)) if p is None else (("flat", p[0]), p[1])
    if k == 2:
        return other(skip(1, rest))
    if k == 3:
        return ("other",), rest
    return None


def members(f, acc, es):
    while True:
        if f == 0 or not es:
            return None
        f -= 1
        if step(es[0]) == 0:
            return acc, es[1:]
        n = name_of(es[0])
        if n is None:
            return None
        v = value(es[1:])
        if v is None:
            return None
        acc, es = acc + [(n, v[0])], v[1]


def twin_object(es):
    if not es or kind(es[0]) != 1:
        return None
    r = members(len(es) - 1, [], es[1:])
    return None if r is None or r[1] else r[0]


def fld(b):
    return b.hex() if b else "-"


def render(ms):
    if ms is None:
        return "invalid"
    out = "object"
    for n, v in ms:
        if v[0] == "text":
            out += " %s=text:%s" % (fld(n), fld(v[1]))
        elif v[0] == "flat":
            out += " %s=flat:%s" % (fld(n), ",".join("%s/%s" % (fld(k), fld(s)) for k, s in v[1]) or "-")
        else:
            out += " %s=other" % fld(n)
    return out


def token(e):
    return e[0] + ":" + e[1].hex() if e[0] in ("n", "t") else e[0]


def request(es):
    return "obj " + (",".join(token(e) for e in es) if es else "-")


def events_of(answer):
    """The events of the driver's `json` answer."""
    if answer == "invalid":
        return None
    es = []
    for w in answer.split(" "):
        if w[:2] in ("n:", "t:"):
            es.append((w[0], bytes.fromhex(w[2:])))
        else:
            es.append((w,))
    return es


def ev(text):
    """Events written as `request` writes them, with names and strings as text."""
    out = []
    for w in text.split(" "):
        out.append((w[0], w[2:].encode()) if w[:2] in ("n:", "t:") else (w,))
    return out


WRITTEN = [
    # flat-any: a member object with a value that is not a string is `other`, never `flat`.
    ("member object with a literal value", "{ n:a { n:b true } }", "object 61=other"),
    ("member object with null", "{ n:a { n:b null } }", "object 61=other"),
    ("member object with false, after a string", "{ n:a { n:b t:c n:d false } }", "object 61=other"),
    ("member object with an array value", "{ n:a { n:b [ } } }", "object 61=other"),
    ("member object with an object value", "{ n:a { n:b { n:c t:d } } }", "object 61=other"),
    ("member object with a value but no name", "{ n:a { t:b t:c } }", "object 61=other"),
    ("member object of strings", "{ n:a { n:b t:c n:d t:e } }", "object 61=flat:62/63,64/65"),
    ("empty member object", "{ n:a { } }", "object 61=flat:-"),
    # trailing: events after the object's Close make the list `invalid`.
    ("an empty object, then a BeginObj", "{ } {", "invalid"),
    ("an empty object, then a Close", "{ } }", "invalid"),
    ("an object, then a string", "{ n:a t:b } t:c", "invalid"),
    ("an object, then a name", "{ n:a t:b } n:c", "invalid"),
    ("two objects", "{ } { }", "invalid"),
    ("an object, then a literal", "{ n:a { n:b t:c } } null", "invalid"),
    # Not one object.
    ("an array", "[ }", "invalid"),
    ("a string", "t:a", "invalid"),
    ("an unclosed object", "{ n:a t:b", "invalid"),
    ("a BeginObj alone", "{", "invalid"),
    ("a name with no value", "{ n:a }", "invalid"),
    ("a value with no name", "{ t:a t:b }", "invalid"),
    ("a Close in a value's place", "{ n:a } }", "invalid"),
    # Members.
    ("an empty object", "{ }", "object"),
    ("members of every kind", "{ n:a t:b n:c true n:d [ t:e } n:f { n:g t:h } }",
     "object 61=text:62 63=other 64=other 66=flat:67/68"),
    ("a repeated name (the twin keeps both)", "{ n:a t:b n:a t:c }", "object 61=text:62 61=text:63"),
]


def json_text(rng, depth):
    """A random value of the JSON subset (no numbers), as text."""
    r = rng.random()
    if depth >= 3 or r < 0.35:
        return rng.choice(['"%s"' % rng.choice(["", "a", "xyz", "ML-DSA-65"]), "true", "false", "null"])
    if r < 0.5:
        return "[" + ",".join(json_text(rng, depth + 1) for _ in range(rng.randint(0, 3))) + "]"
    names = rng.sample(["a", "b", "c", "kty", "pub", ""], rng.randint(0, 4))
    return "{" + ",".join('"%s":%s' % (n, json_text(rng, depth + 1)) for n in names) + "}"


def random_events(rng):
    pool = [("{",), ("[",), ("}",), ("true",), ("false",), ("null",)]
    es = [("{",)] if rng.random() < 0.85 else []
    for _ in range(rng.randint(0, 10)):
        r = rng.random()
        if r < 0.3:
            es.append(("n", rng.choice([b"", b"a", b"b"])))
        elif r < 0.55:
            es.append(("t", rng.choice([b"", b"x", b"yz"])))
        else:
            es.append(rng.choice(pool))
    return es


def changed(rng, es):
    es = list(es)
    pool = [("{",), ("[",), ("}",), ("true",), ("n", b"q"), ("t", b"v")]
    r = rng.random()
    if r < 0.25 and es:
        del es[rng.randrange(len(es))]
    elif r < 0.5:
        es.insert(rng.randint(0, len(es)), rng.choice(pool))
    elif r < 0.75 and es:
        es[rng.randrange(len(es))] = rng.choice(pool)
    else:
        es += [rng.choice(pool) for _ in range(rng.randint(1, 3))]
    return es


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    rng = random.Random(seed)
    J.require("obj -", "json 7b7d")
    failures = []
    counts = {"written": 0, "documents": 0, "random": 0}

    def compare(section, label, es, want=None):
        counts[section] += 1
        twin = render(twin_object(es))
        if want is not None and want != twin:
            failures.append("%s: the written answer %r is not the twin's %r" % (label, want, twin))
        return request(es), twin, label

    cases = [compare("written", label, ev(text), want) for label, text, want in WRITTEN]

    docs = [json_text(rng, 0) for _ in range(600)]
    docs = [d for d in docs if d.startswith("{")] + ['{"jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"x"}}']
    for doc, answer in zip(docs, J.answers(["json " + doc.encode().hex() for doc in docs])):
        es = events_of(answer)
        if es is None:
            failures.append("json refuses the document %r" % doc)
            continue
        cases.append(compare("documents", "the events of " + doc[:60], es))
        cases.append(compare("documents", "the events of %s, then a Close" % doc[:60], es + [("}",)]))

    for i in range(2000):
        es = random_events(rng)
        cases.append(compare("random", "random list %d" % i, es))
        cases.append(compare("random", "random list %d, changed" % i, changed(rng, es)))

    for (line, want, label), got in zip(cases, J.answers([c[0] for c in cases])):
        if got != want:
            failures.append("%s: %s: want %s, got %s" % (label, line[:80], want[:80], got[:80]))
    for f in failures[:20]:
        print("FAIL " + f)
    print("obj: %d written cases, %d document event lists, %d random event lists (seed %d); %d failures"
          % (counts["written"], counts["documents"], counts["random"], seed, len(failures)))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
