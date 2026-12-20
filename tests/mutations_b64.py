"""Worker B's planted bugs (docs/PROOFS.md, "base64" and "PEM"), as exact patches.

Apply bug N to a DISPOSABLE copy of the repository (CONVENTIONS.md, "Twins, mutation and planted
bugs"); the shared checkout is refused:

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/mutations_b64.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //b64:jose_b64 //pem:jose_pem)      # must fail: record what refuses it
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
B64 = "b64/src/lib.rt"
B64_SPEC = "b64/specs/Rfc4648.antt"
PEM = "pem/src/lib.rt"

BUGS = {
    "M5": ("non-canonical base64url accepted: `decode_url` ignores non-zero unused bits in a final "
           "group of 2 or 3 characters (`QR` read as `QQ`)",
           [(B64, "    if v1 % 16u8 != 0u8 {\n", "    if v1 % 16u8 != 0u8 && !url {\n"),
            (B64, "    if v2 % 4u8 != 0u8 {\n", "    if v2 % 4u8 != 0u8 && !url {\n")]),
    "U1": ("`=` accepted at the end of url form: `decode_url` drops one trailing `=`",
           [(B64, "    ensures { result ≡ specs.decode_url s.now }\n{\n    let n: usize = s.len();\n",
             "    ensures { result ≡ specs.decode_url s.now }\n{\n"
             "    let n: usize = if s.len() > 0usize && s[s.len() - 1usize] == 61u8 { s.len() - 1usize } else { s.len() };\n")]),
    "U2": ("`+` accepted in url form (as 62, beside `-`)",
           [(B64, "    } else if c == (if url { 45u8 } else { 43u8 }) {\n",
             "    } else if c == (if url { 45u8 } else { 43u8 }) || c == 43u8 {\n")]),
    "T1": ("twin alphabet entry changed: 62 in the standard alphabet is `,` (44), not `+` (43), in the "
           "twin's `sym` and `val` and, consistently, in the code",
           [(B64_SPEC, "          (cond (eqb v 62) (cond url 45 43) (cond url 95 47))))",
             "          (cond (eqb v 62) (cond url 45 44) (cond url 95 47))))"),
            (B64_SPEC, "          (cond (eqb c (cond url 45 43)) (Some 62)",
             "          (cond (eqb c (cond url 45 44)) (Some 62)"),
            (B64, "    } else if v == 62u8 {\n        if url { 45u8 } else { 43u8 }\n",
             "    } else if v == 62u8 {\n        if url { 45u8 } else { 44u8 }\n"),
            (B64, "    } else if c == (if url { 45u8 } else { 43u8 }) {\n",
             "    } else if c == (if url { 45u8 } else { 44u8 }) {\n")]),
    "T2": ("twin: the unused-bits rule dropped for a final group of two characters (`bytes2`), the code "
           "following it",
           [(B64_SPEC, "bytes2 (Some v0) (Some v1) = cond (eqb (v1 % 16) 0) (Some [ v0 * 4 + v1 / 16 ]) None",
             "bytes2 (Some v0) (Some v1) = cond true (Some [ v0 * 4 + v1 / 16 ]) None"),
            (B64, "    if v1 % 16u8 != 0u8 {\n", "    if false {\n")]),
    "P1": ("PEM CRLF accepted: `decode_chain` removes every CR before reading",
           [(PEM, "    let ders: Vec<Vec<u8>> = match parse(text) {\n",
             "    let mut lf: Vec<u8> = Vec::new();\n    for &c in text {\n        if c != 13u8 {\n"
             "            lf.push(c);\n        }\n    }\n    let text: &[u8] = &lf;\n"
             "    let ders: Vec<Vec<u8>> = match parse(text) {\n")]),
    "P2": ("PEM lines of 65 characters, a final line of 65 included, written and accepted "
           "(`push_lines` wraps after the 65th character)",
           [(PEM, "        if col == 63usize {\n", "        if col == 64usize {\n")]),
    "P3": ("PEM: the comparison of the text with the re-encoding skipped (lenient reading accepted)",
           [(PEM, "    if same(&again, text) {\n", "    if same(&again, &again) {\n")]),
    "P4": ("PEM twin: `accept` without the comparison with the text (any text the lenient reading "
           "reads is accepted), the code following it",
           [("pem/specs/Rfc7468.antt",
             "accept t (Some ds) = cond (filled ds && same (encode_chain ds) t) (Some ds) None",
             "accept t (Some ds) = cond (filled ds && true) (Some ds) None"),
            (PEM, "    if same(&again, text) {\n", "    if same(&again, &again) {\n")]),
}


def disposable(arg, probe):
    """The disposable copy named on the command line; never the shared checkout."""
    target = pathlib.Path(arg).resolve()
    if target == ROOT or not (target / probe).is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
    return target


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        raise SystemExit(f"usage: mutations_b64.py N DIR, N one of {list(BUGS)}")
    target = disposable(sys.argv[2], "b64/src/lib.rt")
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
