"""Planted bugs of jose_obj (docs/PROOFS.md, "Object members"), as exact patches. Plant in place
only under this worker's marker: `echo J > PLANTING.J`, apply, `tools/b build //obj:jose_obj`
(must fail), `git checkout -- obj/`, `rm PLANTING.J`. Each replacement must match exactly once."""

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


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in BUGS:
        for name, (what, _) in BUGS.items():
            print("%-12s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    if not (ROOT / "PLANTING.J").exists():
        raise SystemExit("write the marker first: echo J > PLANTING.J")
    for path, old, new in BUGS[sys.argv[1]][1]:
        text = (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit("%d matches in %s" % (text.count(old), path))
        (ROOT / path).write_text(text.replace(old, new))
    print("planted %s" % sys.argv[1])


if __name__ == "__main__":
    main()
