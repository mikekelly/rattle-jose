"""Strict-LF PEM (docs/PLAN.md §3.2, §7; PROFILE.md "PEM", D-P1) on the proved driver's `pemenc`
and `pemdec` (jose_pem): random DERs of lengths 1 to 8,192 (all up to 200, then around every
multiple of 48) against Python's `base64` and `textwrap`; chains of two and three messages;
certificates made by OpenSSL 3.5.5 (ML-DSA-65 and P-256, `-outform PEM`) round-trip to the DER
OpenSSL gives; and the refusals: CRLF, a CR, blank lines, text before, between or after,
other labels, headers, spaces, lines of 65 or of fewer characters, a missing final LF,
non-canonical base64, an empty message, and empty text.

Run: python3 -I tests/pem.py. Needs bazel-bin/cli/josecli and openssl. Exits 0 only if every
check passes.
"""

import base64
import os
import random
import subprocess
import sys
import tempfile
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.environ.get("JOSECLI") or os.path.join(os.path.dirname(HERE), "bazel-bin", "cli", "josecli")
failures = []
counts = {"checks": 0, "requests": 0}


def check(cond, what):
    counts["checks"] += 1
    if not cond:
        print("FAIL " + what)
        failures.append(what)


def hx(b):
    return b.hex() if b else "-"


def run(lines):
    counts["requests"] += len(lines)
    data = ("".join(l + "\n" for l in lines)).encode()
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("driver exited %d: %s" % (p.returncode, p.stderr.decode(errors="replace")[:500]))
    out = p.stdout.decode().split("\n")
    assert out[-1] == "" and len(out) == len(lines) + 1, (len(out), len(lines))
    return out[:-1]


def pem(der, label="CERTIFICATE"):
    b = base64.b64encode(der).decode()
    return (f"-----BEGIN {label}-----\n" + "\n".join(textwrap.wrap(b, 64)) + "\n"
            + f"-----END {label}-----\n").encode()


def ders_out(ds):
    return "invalid" if ds is None else " ".join(d.hex() for d in ds)


def main():
    rng = random.Random(1)
    lengths = list(range(1, 201))
    for k in range(5, 171):
        lengths += [48 * k - 1, 48 * k, 48 * k + 1]
    lengths += [8191, 8192]
    lengths = sorted(set(l for l in lengths if 1 <= l <= 8192))
    ders = [rng.randbytes(n) for n in lengths]
    reqs = []
    for d in ders:
        reqs += ["pemenc " + hx(d), "pemdec " + hx(pem(d))]
    out = run(reqs)
    for k, d in enumerate(ders):
        check(out[2 * k] == pem(d).hex(), "pemenc of a %d-byte DER is base64 + textwrap" % len(d))
        check(out[2 * k + 1] == d.hex(), "pemdec of the PEM of a %d-byte DER" % len(d))
    n_random = len(ders)

    # Chains.
    chains = []
    for _ in range(40):
        ds = [rng.randbytes(rng.choice([1, 47, 48, 49, 95, 96, 97, 500, 1500])) for _ in range(rng.choice([2, 3]))]
        chains.append(ds)
    out = run(["pemdec " + hx(b"".join(pem(d) for d in ds)) for ds in chains])
    for ds, o in zip(chains, out):
        check(o == ders_out(ds), "a chain of %d messages" % len(ds))

    # OpenSSL certificates (generated in a scratch directory, never a trust store).
    n_openssl = 0
    scratch = os.path.join(os.path.dirname(HERE), "bazel-out")
    with tempfile.TemporaryDirectory(dir=scratch if os.path.isdir(scratch) else None) as tmp:
        certs = []
        for alg, args in (("ml-dsa-65", ["-newkey", "ml-dsa-65"]),
                          ("p-256", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                          ("ml-dsa-87", ["-newkey", "ml-dsa-87"])):
            key, crt = os.path.join(tmp, alg + ".key"), os.path.join(tmp, alg + ".pem")
            subprocess.run(["openssl", "req", "-x509", *args, "-nodes", "-keyout", key, "-out", crt,
                            "-subj", "/CN=rattle-jose test " + alg, "-days", "1", "-outform", "PEM"],
                           check=True, capture_output=True)
            der = subprocess.run(["openssl", "x509", "-in", crt, "-outform", "DER"], check=True,
                                 capture_output=True).stdout
            certs.append((alg, open(crt, "rb").read(), der))
        reqs = []
        for alg, text, der in certs:
            reqs += ["pemdec " + hx(text), "pemenc " + hx(der)]
        reqs.append("pemdec " + hx(b"".join(t for _, t, _ in certs)))
        out = run(reqs)
        for k, (alg, text, der) in enumerate(certs):
            check(out[2 * k] == der.hex(), "OpenSSL %s certificate: pemdec gives OpenSSL's DER" % alg)
            check(out[2 * k + 1] == text.hex(), "OpenSSL %s certificate: pemenc gives OpenSSL's PEM" % alg)
            n_openssl += 1
        check(out[-1] == ders_out([d for _, _, d in certs]), "OpenSSL certificates as one chain")

    # Refusals: each an edit of an accepted text.
    d1, d49, d200 = bytes([0x30]), rng.randbytes(49), rng.randbytes(200)
    base, two = pem(d200), pem(d1) + pem(d49)
    lines = base.split(b"\n")
    refusals = [
        ("CRLF line ends", base.replace(b"\n", b"\r\n")),
        ("CRLF after the END line only", base[:-1] + b"\r\n"),
        ("CRLF after one base64 line", base.replace(b"\n", b"\r\n", 2).replace(b"\r\n", b"\n", 1)),
        ("a CR inside a line", base.replace(lines[1], lines[1][:10] + b"\r" + lines[1][10:])),
        ("a blank line after BEGIN", base.replace(b"-----\n", b"-----\n\n", 1)),
        ("a blank line before END", base.replace(b"\n-----END", b"\n\n-----END")),
        ("a blank line between messages", pem(d1) + b"\n" + pem(d49)),
        ("a blank line at the end", base + b"\n"),
        ("a blank line at the start", b"\n" + base),
        ("text before", b"Certificate:\n" + base),
        ("text between", pem(d1) + b"subject=CN\n" + pem(d49)),
        ("text after", base + b"trailer\n"),
        ("one character after", base + b"A"),
        ("label PRIVATE KEY", pem(d49, "PRIVATE KEY")),
        ("label X509 CERTIFICATE", pem(d49, "X509 CERTIFICATE")),
        ("label TRUSTED CERTIFICATE", pem(d49, "TRUSTED CERTIFICATE")),
        ("lower-case label", pem(d49, "certificate")),
        ("BEGIN and END labels differ", base.replace(b"END CERTIFICATE", b"END CERTIFICATF")),
        ("a header", base.replace(b"-----\n", b"-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n", 1)),
        ("a space after BEGIN", base.replace(b"-----\n", b"----- \n", 1)),
        ("a space at the end of a base64 line", base.replace(lines[1], lines[1] + b" ")),
        ("a tab at the start of a base64 line", base.replace(lines[1], b"\t" + lines[1])),
        ("a 65-character line", base.replace(lines[1] + b"\n" + lines[2], lines[1] + lines[2][:1] + b"\n" + lines[2][1:])),
        ("a 63-character first line", base.replace(lines[1] + b"\n" + lines[2], lines[1][:63] + b"\n" + lines[1][63:] + lines[2])),
        ("all base64 on one line", b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(d200) + b"\n-----END CERTIFICATE-----\n"),
        ("lines of 76 characters (MIME)", b"-----BEGIN CERTIFICATE-----\n" + "\n".join(textwrap.wrap(base64.b64encode(d200).decode(), 76)).encode() + b"\n-----END CERTIFICATE-----\n"),
        ("no LF after END", base[:-1]),
        ("no LF after END in a chain", two[:-1]),
        ("no LF after BEGIN", base.replace(b"-----\n", b"-----", 1)),
        ("non-canonical base64 (Zh==)", b"-----BEGIN CERTIFICATE-----\nZh==\n-----END CERTIFICATE-----\n"),
        ("base64 without padding", b"-----BEGIN CERTIFICATE-----\nMA\n-----END CERTIFICATE-----\n"),
        ("base64url alphabet", b"-----BEGIN CERTIFICATE-----\n-_8=\n-----END CERTIFICATE-----\n"),
        ("an empty message", b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"),
        ("an empty message in a chain", pem(d1) + b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"),
        ("empty text", b""),
        ("only LF", b"\n"),
        ("only BEGIN", b"-----BEGIN CERTIFICATE-----\n"),
        ("five dashes short", base.replace(b"-----BEGIN", b"----BEGIN", 1)),
    ]
    out = run(["pemdec " + hx(t) for _, t in refusals])
    for (why, t), o in zip(refusals, out):
        check(o == "invalid", "refused: " + why)

    print("%d checks: %d random DERs, %d chains, %d OpenSSL certificates, %d refusals, in %d requests"
          % (counts["checks"], n_random, len(chains), n_openssl, len(refusals), counts["requests"]))
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
