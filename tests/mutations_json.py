"""The planted bugs of jose_json (docs/PROOFS.md, "JSON"), as exact patches: applies bug N to
the working tree, or lists them.

The checkout is shared, so plant in place only under the marker (tasks/COMMON.md):

    echo J > PLANTING
    python3 -I tests/mutations_json.py N
    tools/b build //json:jose_json            # the verdict: must fail (or the KATs must)
    ...                                       # optionally the tests, on a build without proofs
    git checkout -- json/ && git status --short json/
    rm PLANTING

Each replacement must match exactly once, or nothing is written.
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
            print("%-15s %s" % (name, what))
        raise SystemExit(2 if len(sys.argv) > 1 else 0)
    if (ROOT / "PLANTING").read_text().strip() != "J" if (ROOT / "PLANTING").exists() else True:
        raise SystemExit("write the marker first: echo J > PLANTING")
    apply(sys.argv[1])


if __name__ == "__main__":
    main()
