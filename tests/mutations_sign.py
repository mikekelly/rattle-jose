"""The planted bugs of jose_sign (docs/PROOFS.md, "Signing"), as exact patches, applied to a
DISPOSABLE copy of the repository (CONVENTIONS.md; the shared checkout is refused):

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/mutations_sign.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //sign:jose_sign)   # the verdict: must fail
    (cd ../rattle-jose-plant && tools/b clean --expunge && bazel shutdown)
    git worktree remove --force ../rattle-jose-plant

`python3 -I tests/mutations_sign.py` lists them. Each replacement must match exactly once, or
nothing is written. (order, kid and std were first measured in place under worker J's marker,
before this script required a disposable copy.)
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
    # The read-back clause of `sign_jws`'s `signed` (F's gap, 20 Dec): each claims something false
    # about the signature that the body carries, and must be refused by the proof.
    "slen": ("the contract claims the signature is 3,308 bytes",
             [(LIB, "          × (length s ≡ 3309) × (rt.small s ≡ true)\n",
               "          × (length s ≡ 3308) × (rt.small s ≡ true)\n")]),
    "ssig": ("the contract claims the body's JWS signature is the base64url text of s, not s",
             [(LIB, "          × (jws.sig b ≡ s)\n", "          × (jws.sig b ≡ encode_url s)\n")]),
    "sinput": ("the contract claims the signing input with P and Q swapped",
               [(LIB, "          × (jws.signing_input b ≡ msg.jws (twin.protected k.now nonce.now url.now key.now) (encode_url payload.now))\n",
                 "          × (jws.signing_input b ≡ msg.jws (encode_url payload.now) (twin.protected k.now nonce.now url.now key.now))\n")]),
}


def apply(name, target):
    _, patches = BUGS[name]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (target / path).read_text()
        if text.count(old) != 1:
            raise SystemExit("bug %s: %d matches in %s" % (name, text.count(old), path))
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (target / path).write_text(text)
    print("planted %s in %s: %s" % (name, target, BUGS[name][0]))


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        for name, (what, _) in BUGS.items():
            print("%-8s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    target = pathlib.Path(sys.argv[2]).resolve()
    if target == ROOT or not (target / LIB).is_file():
        raise SystemExit("DIR must be a disposable copy of the repository, not the shared checkout: %s" % target)
    apply(sys.argv[1], target)


if __name__ == "__main__":
    main()
