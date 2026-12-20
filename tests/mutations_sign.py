"""The planted bugs of jose_sign (docs/PROOFS.md, "Signing"), as exact patches: applies bug N to
the working tree, or lists them.

The checkout is shared, so plant in place only under this worker's marker (tasks/WAVE2.md):

    echo J > PLANTING.J
    python3 -I tests/mutations_sign.py N
    tools/b build //sign:jose_sign            # the verdict: must fail
    ...                                       # optionally tests/sign.py, on a build without proofs
    git checkout -- sign/ && git status --short sign/
    rm PLANTING.J

Each replacement must match exactly once, or nothing is written.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIB = "sign/src/lib.rt"

NONCE = ('    append(&mut out, b"{\\"alg\\":\\"ML-DSA-65\\",\\"nonce\\":");\n'
         '    append(&mut out, jose_json::write_text(nonce).as_slice());\n'
         '    append(&mut out, b",\\"url\\":");\n'
         '    append(&mut out, jose_json::write_text(url).as_slice());\n')

BUGS = {
    "order": ("header member order changed in the code only: url before nonce",
              [(LIB, NONCE,
                '    append(&mut out, b"{\\"alg\\":\\"ML-DSA-65\\",\\"url\\":");\n'
                '    append(&mut out, jose_json::write_text(url).as_slice());\n'
                '    append(&mut out, b",\\"nonce\\":");\n'
                '    append(&mut out, jose_json::write_text(nonce).as_slice());\n')]),
    "kid": ("kid written without escaping (between quotes, as it is)",
            [(LIB, "            append(&mut out, jose_json::write_text(kid.as_slice()).as_slice());\n",
              "            out.push(34);\n            append(&mut out, kid.as_slice());\n            out.push(34);\n")]),
    "std": ("payload encoded with the standard alphabet (padded)",
            [(LIB, "    let q = jose_b64::encode_url(payload);\n", "    let q = jose_b64::encode_std(payload);\n")]),
}


def apply(name):
    _, patches = BUGS[name]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit("bug %s: %d matches in %s" % (name, text.count(old), path))
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (ROOT / path).write_text(text)
    print("planted %s: %s" % (name, BUGS[name][0]))


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in BUGS:
        for name, (what, _) in BUGS.items():
            print("%-8s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    marker = ROOT / "PLANTING.J"
    if not marker.exists():
        raise SystemExit("write the marker first: echo J > PLANTING.J")
    apply(sys.argv[1])


if __name__ == "__main__":
    main()
