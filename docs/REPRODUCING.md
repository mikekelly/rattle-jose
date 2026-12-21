# Reproducing

How to rebuild rattle-jose and re-run its tests, and what a successful run prints. The last
recorded result, with the driver's hash at each revision, is in [HANDOFF.md](HANDOFF.md).

## Checkouts

Only a sibling checkout of [Rattle](https://github.com/anthropics/rattle) at
`3237c1496bb7566637d2bacf51c67d8c984d4e56` is needed next to this repository, with its compiler
built, so that `MODULE.bazel`'s `../rattle/rattle` resolves:

```
some-directory/
  rattle/          the Rattle repository (its module is rattle/rattle; the compiler is rattle/rattle/build/rattle)
  rattle-jose/     this repository
```

Every other dependency is fetched by Bazel from its pinned GitHub commit (`MODULE.bazel`):

| Dependency | Pin | Note |
|---|---|---|
| [rattle-sha2](https://github.com/mikekelly/rattle-sha2) | `917a2f28aa20026a19ffb1c5fb2e102ed3e6b0c3` | `main`, which gained one-shot SHA-256 at `917a2f2`; the last result in HANDOFF (21 December 2026) is at this pin, and the first results were measured on its `sha256` branch (`cd39a31`, code as at `bdeba18`) |
| [rattle-http](https://github.com/mikekelly/rattle-http) `shared/` | `bfbd2d467a771b83264cb9a32ebc3b33198af12c` | the shared crate; `shared/` is unchanged since rattle-http `fbe939b`, where the first results in HANDOFF were measured; the last is at this pin |
| [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa) | `f36032f` | through the shared crate |
| [rattle-sha3](https://github.com/mikekelly/rattle-sha3) | `74185fa` | through the shared crate |

The tests need Python 3 and, for `tests/pem.py`, `tests/jws.py` and `tests/interop.py`, an
`openssl` with ML-DSA (the recorded runs used OpenSSL 3.5.5).

## Commands

```sh
sha256sum ../rattle/rattle/build/rattle      # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
bazel build //cli:josecli                     # the verdict: the proofs of every crate
for t in b64 pem json thumbprint rfc9964 sign protocol jws interop obj; do python3 -I tests/$t.py; done
python3 -I tests/jws.py 2; python3 -I tests/obj.py 2   # the second seeds
```

The tests drive `bazel-bin/cli/josecli`; `JOSECLI=path` names another driver (`tests/json.py`
takes it as its argument).

`tools/b` is an optional helper with the same arguments as `bazel`: it checks the compiler's
SHA-256 above and then runs Bazel, pinned to the CPUs in `RATTLE_CPUS` (a `taskset` CPU list)
through a sibling rattle-http's `tools/slice-lock` when that variable is set, and directly
otherwise. The planted-bug scripts call it.

An untracked `user.bazelrc` may hold settings for your machine, such as `--jobs` or
`--repository_cache` (`.bazelrc` imports it if present).

## What a successful run prints

`bazel build //cli:josecli` exits 0: AnTT has checked every crate's proofs and Rattle has given
the driver its verdict. Each test script exits 0 and ends by reporting no failure (`0 failure(s)`,
`0 failures` or `PASS`). The recorded counts, all with 0 failures:

| Test | Result |
|---|---|
| `b64` | 67,316 checks |
| `pem` | 1,485 checks |
| `json` | PASS (4,000 documents per seed, 1,814 `write_text`) |
| `thumbprint` | 90 checks |
| `rfc9964` | 12 checks |
| `sign` | 347 requests |
| `protocol` | 161 malformed requests, 5 lines that are not UTF-8, 24 groups |
| `jws` | 905 cases (seed 1: 3,764 checks; seed 2: 3,744) |
| `interop` | 75 signatures, 30 round trips, 581 checks (with the whole `Checked` value of each round trip) |
| `obj` | seed 1: 24 written cases, 588 document event lists, 4,000 random event lists; seed 2: 24, 532, 4,000 |

The driver's SHA-256 at `218adf9` (21 December 2026, with the pins above; later commits change
only documents) is
`c9e9eea5cdf914c2585e9475aafa1306474adb3254e626e4418731e624c19f60`; every suite above passed on
it. It changed from `b695545c04398e106c7ddc6abac056a30a5f4b52f603a799c60d4c5a474bcd93` (`fa628ed`,
unchanged at `eef5c6a`, when the dependencies were re-pinned to their GitHub commits) because the
driver gained the `obj` and `jwscheck` commands and `jose_jws` the accessors of `Checked`.

## Planted bugs

Every mutation script (`tests/mutations_*.py`) writes one planted bug into a disposable copy of
the repository named on its command line, and refuses the checkout it is run from. Each script's
header gives the commands; `tests/replant.py` re-measures a list of bugs in such a copy. The
results are in [PROOFS.md](PROOFS.md).
