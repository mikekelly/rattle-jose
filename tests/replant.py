"""Re-measures planted bugs in a disposable copy (final review finding 3), and writes one JSON
line per bug: the revision, what the proof build said, and what the tests said.

    git worktree add --detach ../rattle-jose-plant HEAD && cp user.bazelrc ../rattle-jose-plant/
    python3 -I tests/replant.py ../rattle-jose-plant results.jsonl [SCRIPT:BUG ...]

Run from the shared checkout: the mutation scripts are the shared checkout's, and they refuse to
write anywhere but the disposable copy. For each bug the copy is reset to its commit
(`git checkout -- .`), the bug applied, the crate built with its proofs (`tools/b build`), and,
when the bug changes code, the driver built there without proofs (`proved = False` on cli's rule,
in the copy only) and the area's tests run on it.
"""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# script, bug -> (proof targets, tests run when code changes; [] = the code is unchanged)
AREAS = {
    "json": (["//json:jose_json"], ["json"]),
    "obj": (["//obj:jose_obj"], ["obj", "jws"]),
    "b64": (["//b64:jose_b64", "//pem:jose_pem"], ["b64", "pem"]),
    "thumb": (["//thumb:jose_thumb"], ["thumbprint"]),
    "jws": (["//jws:jose_jws"], ["jws", "interop"]),
    "sign": (["//sign:jose_sign"], ["sign"]),
}
TWIN_ONLY = {("json", "twin-duplicate"), ("json", "twin-depth"), ("obj", "twin-flat"), ("jws", "PRIV")}
UNPROVED = ('    whole_program = True,\n', '    whole_program = True,\n    proved = False,\n')


def run(cmd, cwd, env=None, timeout=21600):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def refusal(text):
    keep = [l.strip() for l in text.splitlines()
            if l.startswith("error") or l.lstrip().startswith("goal ") or "differ" in l]
    return keep[:4]


def summary(text):
    keep = [l for l in text.splitlines() if any(w in l for w in ("failure", "mismatch", "FAIL", "PASS", "checks"))]
    return keep[-3:]


def main():
    target = pathlib.Path(sys.argv[1]).resolve()
    out = pathlib.Path(sys.argv[2])
    todo = sys.argv[3:]
    if target == ROOT:
        raise SystemExit("the disposable copy must not be the shared checkout")
    rev = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for item in todo:
        script, bug = item.split(":")
        targets, tests = AREAS[script]
        run(["git", "checkout", "--", "."], target)
        rc, text = run([sys.executable, "-I", str(ROOT / "tests" / f"mutations_{script}.py"), bug, str(target)], ROOT)
        if rc != 0:
            rec = {"script": script, "bug": bug, "rev": rev, "applied": False, "why": text.strip()[-300:]}
            out.open("a").write(json.dumps(rec) + "\n")
            continue
        rc, text = run(["tools/b", "build"] + targets, target)
        rec = {"script": script, "bug": bug, "rev": rev, "applied": True,
               "proof_build_rc": rc, "proof_refusal": refusal(text)}
        if (script, bug) not in TWIN_ONLY:
            cli = target / "cli" / "BUILD.bazel"
            cli.write_text(cli.read_text().replace(*UNPROVED))
            rc2, text2 = run(["tools/b", "build", "//cli:josecli"], target)
            rec["unproved_driver_rc"] = rc2
            if rc2 == 0:
                env = dict(os.environ, JOSECLI=str(target / "bazel-bin" / "cli" / "josecli"))
                rec["tests"] = {}
                for t in tests:
                    extra = [env["JOSECLI"]] if t == "json" else []   # json.py takes the driver as its argument
                    rc3, text3 = run([sys.executable, "-I", str(ROOT / "tests" / f"{t}.py")] + extra, ROOT, env)
                    rec["tests"][t] = {"rc": rc3, "summary": summary(text3)}
        else:
            rec["tests"] = "code unchanged"
        run(["git", "checkout", "--", "."], target)
        out.open("a").write(json.dumps(rec) + "\n")
        print(script, bug, "proof rc", rec["proof_build_rc"], flush=True)


if __name__ == "__main__":
    main()
