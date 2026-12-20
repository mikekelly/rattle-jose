"""Planted bugs of jose_obj (docs/PROOFS.md, "Object members"), as exact patches; with no argument, lists them.

Apply bug N to a DISPOSABLE copy of the repository (CONVENTIONS.md, "Twins, mutation and planted
bugs"); the shared checkout is refused:

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/mutations_obj.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //obj:jose_obj)      # must fail: record what refuses it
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
LIB = "obj/src/lib.rt"
TWIN = "obj/specs/Obj.antt"

BUGS = {
    "flat-any": ("a member object with a non-string value read as flat (the value's text not checked)",
                 [(LIB, "        let s = match text_of(&evs[j + 1]) {\n            None => return None,\n            Some(s) => s,\n        };\n",
                   "        let s = match text_of(&evs[j + 1]) {\n            None => Vec::new(),\n            Some(s) => s,\n        };\n")]),
    "trailing": ("events after the object's Close accepted",
                 [(LIB, "            if i + 1 == evs.len() {", "            if i + 1 <= evs.len() {")]),
    "lookup-next": ("lookup answers the index after the match",
                    [(LIB, "        if jose_json::same(fields[i].0.as_slice(), name) {\n            return Some(i);\n        }\n        i += 1;\n    }\n    None\n}\n\n/// The index of the first pair",
                      "        if jose_json::same(fields[i].0.as_slice(), name) {\n            return Some(i + 1);\n        }\n        i += 1;\n    }\n    None\n}\n\n/// The index of the first pair")]),
    "twin-flat": ("the twin's flat reader accepts a literal as a string (VFlat with an empty value)",
                  [(TWIN, "        | Some n ↦ elim (text_of e2) [\n              None ↦ None\n",
                    "        | Some n ↦ elim (text_of e2) [\n              None ↦ flat (acc ++ [ (n, []) ]) es\n")]),
}


def disposable(arg, probe):
    """The disposable copy named on the command line; never the shared checkout."""
    target = pathlib.Path(arg).resolve()
    if target == ROOT or not (target / probe).is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
    return target


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        for name, (what, _) in BUGS.items():
            print("%-12s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    target = disposable(sys.argv[2], "obj/src/lib.rt")
    for path, old, new in BUGS[sys.argv[1]][1]:
        text = (target / path).read_text()
        if text.count(old) != 1:
            raise SystemExit("%d matches in %s" % (text.count(old), path))
        (target / path).write_text(text.replace(old, new))
    print("planted %s" % sys.argv[1])


if __name__ == "__main__":
    main()
