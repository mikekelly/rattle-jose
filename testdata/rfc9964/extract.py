"""Extracts RFC 9964 Appendix A.1's three JOSE examples (Figures 3-5: ML-DSA-44, -65, -87).

Run: python3 -I testdata/rfc9964/extract.py RFC9964.TXT
Writes testdata/rfc9964/ml-dsa-{44,65,87}.json: the figure's JSON, with the line breaks that
the RFC's layout puts inside strings removed (the RFC wraps long strings at 72 columns; no
string in these figures contains a space or a line break of its own). Nothing else changes.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def figures(text):
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("A.1.  JOSE"))
    end = next(i for i, l in enumerate(lines) if l.startswith("A.2.  COSE"))
    body = [l for l in lines[start + 1:end]
            if not l.startswith("RFC 9964") and "[Page" not in l and l != "\f"]
    out, cur = [], None
    for l in body:
        if l == "{":
            cur = [l]
        elif cur is not None:
            cur.append(l)
            if l == "}":
                out.append("\n".join(cur))
                cur = None
    return out


def unwrap(fig):
    """Removes newlines inside JSON strings, and the page-break lines the RFC inserts."""
    res, in_str, esc = [], False, False
    for c in fig:
        if in_str:
            if c == "\n":
                continue
            res.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            res.append(c)
            if c == '"':
                in_str = True
    return "".join(res)


def main():
    text = open(sys.argv[1], encoding="utf-8-sig").read().replace("\f", "").replace("\r", "")
    figs = [json.loads(unwrap(f)) for f in figures(text)]
    assert len(figs) == 3, len(figs)
    for fig, name in zip(figs, ["44", "65", "87"]):
        assert fig["jwk"]["alg"] == "ML-DSA-" + name
        with open(os.path.join(HERE, "ml-dsa-%s.json" % name), "w") as f:
            json.dump(fig, f, indent=2, sort_keys=False)
            f.write("\n")
        print(name, sorted(fig), sorted(fig["jwk"]), len(fig["jws"]))


if __name__ == "__main__":
    main()
