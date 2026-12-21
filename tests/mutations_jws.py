"""The planted bugs of jose_jws (docs/PROOFS.md, "JWS"; PLAN.md §8, M1-M3, M7-M9 and more), as
exact patches, applied to a DISPOSABLE copy of the repository (CONVENTIONS.md "Twins, mutation and
planted bugs"): never to the shared checkout, which this script refuses.

    git worktree add --detach ../rattle-jose-plant HEAD     # a sibling, so MODULE.bazel's
    cp user.bazelrc ../rattle-jose-plant/                   # relative overrides still resolve
    python3 -I tests/mutations_jws.py N ../rattle-jose-plant
    (cd ../rattle-jose-plant && tools/b build //jws:jose_jws)          # the proof
    # the tests, on a driver built there without proofs (`proved = False` on cli's rule, in the
    # disposable copy only): JOSECLI=../rattle-jose-plant/bazel-bin/cli/josecli tests/jws.py, …
    (cd ../rattle-jose-plant && tools/b clean --expunge && bazel shutdown)
    git worktree remove --force ../rattle-jose-plant

Each replacement must match exactly once, or nothing is written. (Bugs M1-M9, LOGFULL, PRIV and
R6R7 were first measured in place under worker B's marker, before this script required a
disposable copy; M3b was measured in a disposable copy.)
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CODE = "jws/src/lib.rt"
TWIN = "jws/specs/Jws.antt"
CALL = "    let ok = sig::verify_jws(log, &pk, c.protected.as_slice(), c.payload_text.as_slice(), &signature);\n"

BUGS = {
    "M1": ("the signature checked over a re-serialized header: P' = base64url of the canonical header "
           "JSON (jose_sign's form: alg, nonce, url, jwk|kid, minimal escaping) rebuilt from the parsed "
           "header, in place of the received `protected` string (written inline: jose_sign now depends "
           "on jose_jws, so jose_jws cannot depend on it)",
           [(CODE, CALL,
             "    let mut hj: Vec<u8> = copy(b\"{\\\"alg\\\":\\\"ML-DSA-65\\\",\\\"nonce\\\":\");\n"
             "    hj.extend_from_slice(jose_json::write_text(c.header.nonce.as_slice()).as_slice());\n"
             "    hj.extend_from_slice(b\",\\\"url\\\":\");\n"
             "    hj.extend_from_slice(jose_json::write_text(c.header.url.as_slice()).as_slice());\n"
             "    match &c.header.key {\n"
             "        KeyRef::Jwk(k) => {\n"
             "            hj.extend_from_slice(b\",\\\"jwk\\\":{\\\"kty\\\":\\\"AKP\\\",\\\"alg\\\":\\\"ML-DSA-65\\\",\\\"pub\\\":\\\"\");\n"
             "            hj.extend_from_slice(jose_b64::encode_url(&k.to_bytes()).as_slice());\n"
             "            hj.extend_from_slice(b\"\\\"}}\");\n"
             "        }\n"
             "        KeyRef::Kid(i) => {\n"
             "            hj.extend_from_slice(b\",\\\"kid\\\":\");\n"
             "            hj.extend_from_slice(jose_json::write_text(i.as_slice()).as_slice());\n"
             "            hj.push(125u8);\n"
             "        }\n"
             "    }\n"
             "    let rebuilt = jose_b64::encode_url(hj.as_slice());\n"
             "    let ok = sig::verify_jws(log, &pk, rebuilt.as_slice(), c.payload_text.as_slice(), &signature);\n")]),
    "M2": ("the url check skipped (`resolve` never answers WrongUrl)",
           [(CODE, "    if !same(c.header.url.as_slice(), expected_url) {\n", "    if false {\n")]),
    "M3": ("`kid` and `jwk` both accepted (`key_ref`'s check for a `kid` beside the `jwk` removed)",
           [(CODE, "            if has_member(hfs, b\"kid\") {\n                return None;\n            }\n", "")]),
    "M3b": ("`kid` and `jwk` both accepted, reaching acceptance: `key_ref`'s check removed (as M3) and "
            "`header_of`'s count of four relaxed to admit exactly the five-member header with both a "
            "`jwk` and a `kid`",
            [(CODE, "            if has_member(hfs, b\"kid\") {\n                return None;\n            }\n", ""),
             (CODE, "    if hfs.len() != 4 {\n        return None;\n    }\n",
              "    if hfs.len() != 4 && !(hfs.len() == 5 && has_member(hfs, b\"jwk\") && has_member(hfs, b\"kid\")) {\n        return None;\n    }\n")]),
    "M7": ("`Ok` without its ok entry: the wrapper's verdict ignored",
           [(CODE, "    if !ok {\n        return Err(JwsError::BadSignature);\n    }\n", "    let _ = ok;\n")]),
    "M8a": ("an entry for a different message: the signature checked over P ‖ \".\" with an empty payload",
            [(CODE, CALL, "    let ok = sig::verify_jws(log, &pk, c.protected.as_slice(), b\"\", &signature);\n")]),
    "M8b": ("an entry for a different key: the zero key",
            [(CODE, CALL, "    let _ = pk;\n    let ok = sig::verify_jws(log, &Public65::from_bytes([0u8; 1952]), c.protected.as_slice(), c.payload_text.as_slice(), &signature);\n")]),
    "M8c": ("an entry for a different signature: the zero signature",
            [(CODE, CALL, "    let _ = signature;\n    let ok = sig::verify_jws(log, &pk, c.protected.as_slice(), c.payload_text.as_slice(), &Sig65::from_bytes([0u8; 3309]));\n")]),
    "M8d": ("an entry for a different purpose: `sig::verify_csr_sig` (CsrSelf) on the same bytes P ‖ \".\" ‖ Q",
            [(CODE, CALL,
              "    let mut m = copy(c.protected.as_slice());\n    m.push(46u8);\n"
              "    m.extend_from_slice(c.payload_text.as_slice());\n"
              "    let ok = sig::verify_csr_sig(log, &pk, m.as_slice(), &signature);\n")]),
    "M9": ("an entry index from before the call (`entry: 0`)",
           [(CODE, "    Ok(JwsVerified { header, payload, entry })\n",
             "    let _ = entry;\n    Ok(JwsVerified { header, payload, entry: 0 })\n")]),
    "LF": ("the LogFull check removed: a full log is reported as BadSignature (the wrapper refuses to append)",
           [(CODE, "    if log.len() >= LOG_LIMIT {\n        return Err(JwsError::LogFull);\n    }\n", "")]),
    "PRIV": ("twin: `priv` admitted in `akp` (four members counted), the code unchanged",
             [(TWIN, "akp kvs =\n  cond (eqb (length kvs) 3)", "akp kvs =\n  cond (eqb (length kvs) 4)")]),
    "CHK": ("`Checked::payload_text` answers the received `protected` string (an accessor added on 21 Dec "
            "2026 for the driver's `jwscheck`)",
            [(CODE, "    pub fn payload_text(&self) -> &[u8]\n        ensures { result.now ≡ self.now.3 }\n    {\n"
                    "        self.payload_text.as_slice()\n",
              "    pub fn payload_text(&self) -> &[u8]\n        ensures { result.now ≡ self.now.3 }\n    {\n"
              "        self.protected.as_slice()\n")]),
    "R67": ("R6 and R7 in the wrong order in the code (a bad jwk refused before a bad alg)",
            [(CODE,
              "    if !alg_ok(r.2.as_slice()) {\n        return Err(Refusal::BadSignatureAlgorithm);\n    }\n"
              "    if !jwk_ok(r.2.as_slice()) {\n        return Err(Refusal::BadPublicKey);\n    }\n",
              "    if !jwk_ok(r.2.as_slice()) {\n        return Err(Refusal::BadPublicKey);\n    }\n"
              "    if !alg_ok(r.2.as_slice()) {\n        return Err(Refusal::BadSignatureAlgorithm);\n    }\n")]),
}


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        raise SystemExit(f"usage: mutations_jws.py N DIR, N one of {list(BUGS)}, DIR a disposable copy")
    target = pathlib.Path(sys.argv[2]).resolve()
    if target == ROOT or not (target / "jws" / "src" / "lib.rt").is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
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
