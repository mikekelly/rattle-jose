"""Worker B's planted bugs in jose_thumb (docs/PROOFS.md, "Thumbprint"), as exact patches:
applies bug N to the working tree of the shared checkout, in place.

    echo B > PLANTING.B                     # the marker for worker B's plants
    python3 -I tests/mutations_thumb.py N
    tools/b run //thumb:jose_thumb.dev      # the crate's trial
    git checkout -- thumb && git status --short thumb    # restore: clean
    rm PLANTING.B

Each replacement must match exactly once, or nothing is written.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CODE = "thumb/src/lib.rt"
TWIN = "thumb/specs/Thumb.antt"
# `{"alg":"ML-DSA-65","kty":"AKP","pub":"` and `{"kty":"AKP","alg":"ML-DSA-65","pub":"`.
CODE_PREFIX = ("        123u8, 34u8, 97u8, 108u8, 103u8, 34u8, 58u8, 34u8, 77u8, 76u8, 45u8, 68u8, 83u8, 65u8,\n"
               "        45u8, 54u8, 53u8, 34u8, 44u8, 34u8, 107u8, 116u8, 121u8, 34u8, 58u8, 34u8, 65u8, 75u8,\n"
               "        80u8, 34u8, 44u8, 34u8, 112u8, 117u8, 98u8, 34u8, 58u8, 34u8,\n")
CODE_PREFIX_KTY = ", ".join("%du8" % b for b in b'{"kty":"AKP","alg":"ML-DSA-65","pub":"') + ",\n"
TWIN_PREFIX = ("PREFIX = [ 123, 34, 97, 108, 103, 34, 58, 34, 77, 76, 45, 68, 83, 65, 45, 54, 53, 34, 44, 34, 107,\n"
               "           116, 121, 34, 58, 34, 65, 75, 80, 34, 44, 34, 112, 117, 98, 34, 58, 34 ]")
TWIN_PREFIX_KTY = "PREFIX = [ " + ", ".join(str(b) for b in b'{"kty":"AKP","alg":"ML-DSA-65","pub":"') + " ]"

BUGS = {
    "K1": ("member order `kty, alg, pub` (not RFC 7638 §3.3's lexicographic `alg, kty, pub`), in the "
           "twin and, consistently, in the code",
           [(TWIN, TWIN_PREFIX, TWIN_PREFIX_KTY), (CODE, CODE_PREFIX, "        " + CODE_PREFIX_KTY)]),
    "K1c": ("member order `kty, alg, pub` in the code only", [(CODE, CODE_PREFIX, "        " + CODE_PREFIX_KTY)]),
    "K2": ("`pub` written with padding (and the standard alphabet: jose_b64's padded encoder) in the "
           "thumbprint input",
           [(CODE, "    let text: Vec<u8> = jose_b64::encode_url(&bytes);\n",
             "    let text: Vec<u8> = jose_b64::encode_std(&bytes);\n")]),
    "K3": ("the thumbprint written in the standard alphabet, padded (`thumbprint_b64`)",
           [(CODE, "    jose_b64::encode_url(&digest)\n", "    jose_b64::encode_std(&digest)\n")]),
    "K4": ("the key authorization without its `.`",
           [(CODE, "    out.push(46u8);\n", "")]),
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in BUGS:
        raise SystemExit(f"usage: mutations_thumb.py N, N one of {list(BUGS)}")
    name, patches = BUGS[sys.argv[1]]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"bug {sys.argv[1]}: the text to replace occurs {text.count(old)} times in {path}")
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (ROOT / path).write_text(text)
    print(f"planted bug {sys.argv[1]}: {name}")


if __name__ == "__main__":
    main()
