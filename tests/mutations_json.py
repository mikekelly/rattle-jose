"""The planted bugs of jose_json (docs/PROOFS.md, "JSON"), as exact patches; with no argument, lists them.

Apply bug N to a DISPOSABLE copy of the repository (CONVENTIONS.md, "Twins, mutation and planted
bugs"); the shared checkout is refused:

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/mutations_json.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //json:jose_json)      # must fail: record what refuses it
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
LIB = "json/src/lib.rt"
TWIN = "json/specs/Rfc8259.antt"

BUGS = {
    "M4": ("a duplicate member name is not detected: the object keeps both members, so a reader "
           "that collects members into a map silently takes the last (`seen_has` check removed)",
           [(LIB, "            if seen_has(&seen, name.as_slice()) {\n                return None;\n            }\n",
             "")]),
    "M4b": ("duplicate names compared as never equal: `seen_has` answers false on a match",
            [(LIB, "        if same(s.as_slice(), name) {\n            return true;\n        }",
              "        if same(s.as_slice(), name) {\n            return false;\n        }")]),
    "depth": ("the depth limit off by one: documents of depth 5 accepted",
              [(LIB, "    match value(input, i, MAX_DEPTH, &mut out) {",
                "    match value(input, i, MAX_DEPTH + 1, &mut out) {")]),
    "surrogate": ("a lone low surrogate escape (\\uDC00–\\uDFFF) accepted, written as its 3-byte "
                  "encoding (CESU-style)",
                  [(LIB, "            } else if 56320 <= h && h <= 57343 {\n                None\n            } else {\n",
                    "            } else {\n")]),
    "overlong": ("an overlong two-byte sequence accepted: lead bytes C0 and C1 given width 2",
                 [(LIB, "    } else if 194 <= a && a <= 223 {", "    } else if 192 <= a && a <= 223 {")]),
    "number": ("a number accepted: a single digit read as an empty string value",
               [(LIB, "                out.push(Event::Null);\n                Some(j)\n            }\n        }\n    } else {\n        None\n    }\n}",
                 "                out.push(Event::Null);\n                Some(j)\n            }\n        }\n"
                 "    } else if 48 <= c && c <= 57 {\n        out.push(Event::Text(Vec::new()));\n        Some(i)\n"
                 "    } else {\n        None\n    }\n}")]),
    "trailing": ("trailing garbage accepted: the check that the document ends after its value and "
                 "whitespace removed",
                 [(LIB, "            if k == input.len() && within_values(&out) {",
                   "            if k <= input.len() && within_values(&out) {")]),
    "twin-duplicate": ("the twin's duplicate check removed (the code unchanged)",
                       [(TWIN, "      | Some s ↦ cond (seen_has seen s.0) None", "      | Some s ↦ cond false None")]),
    "twin-depth": ("the twin's depth limit 5 (the code unchanged)",
                   [(TWIN, "max_depth = 4", "max_depth = 5")]),
}


def disposable(arg, probe):
    """The disposable copy named on the command line; never the shared checkout."""
    target = pathlib.Path(arg).resolve()
    if target == ROOT or not (target / probe).is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
    return target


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
    print("planted %s: %s" % (name, BUGS[name][0]))


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        for name, (what, _) in BUGS.items():
            print("%-15s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    apply(sys.argv[1], disposable(sys.argv[2], "json/src/lib.rt"))


if __name__ == "__main__":
    main()
