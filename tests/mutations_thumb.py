"""Worker B's planted bugs in jose_thumb (docs/PROOFS.md, "Thumbprint"), as exact patches.

Apply bug N to a DISPOSABLE copy of the repository (CONVENTIONS.md, "Twins, mutation and planted
bugs"); the shared checkout is refused:

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/mutations_thumb.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //thumb:jose_thumb)      # must fail: record what refuses it
    (cd ../rattle-jose-plant && tools/b clean --expunge && bazel shutdown)
    git worktree remove --force ../rattle-jose-plant

Each replacement must match exactly once, or nothing is written.

(Historical note: this campaign was first measured in place in the shared checkout under a worker's
marker file, before CONVENTIONS.md's disposable-copy rule was enforced here; every bug was
re-measured in a disposable copy on 20 Dec 2026 for the final review, recorded in docs/PROOFS.md.)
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


def disposable(arg, probe):
    """The disposable copy named on the command line; never the shared checkout."""
    target = pathlib.Path(arg).resolve()
    if target == ROOT or not (target / probe).is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
    return target


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        raise SystemExit(f"usage: mutations_thumb.py N DIR, N one of {list(BUGS)}")
    target = disposable(sys.argv[2], "thumb/src/lib.rt")
    name, patches = BUGS[sys.argv[1]]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (target / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"bug {sys.argv[1]}: the text to replace occurs {text.count(old)} times in {path}")
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (target / path).write_text(text)
    print(f"planted bug {sys.argv[1]} in {target}: {name}")


if __name__ == "__main__":
    main()
