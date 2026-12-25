# scriptlab

A from-scratch **Bitcoin Script engine in pure Python** (no dependencies) plus a **differential tester**
that checks it against Bitcoin Core on regtest. If the two ever disagree about whether a script spend is
valid, that is a bug in one of them, and the harness records the exact case.

## Honest status (v0.1)

| Part | Status |
|---|---|
| Interpreter (all non-Taproot opcodes, limits, flags, P2SH, P2WSH, P2WPKH, CLTV/CSV, CHECKSIG/MULTISIG) | Done. 38 unit tests pass. |
| ECDSA / secp256k1, RIPEMD-160, legacy + BIP143 sighash | Done. Checked against known hash/curve values and by sign-then-verify round trips. |
| Step-by-step trace CLI | Done. |
| Runner for Bitcoin Core's `script_tests.json` format | Done and tested on a hand-written sample. **Core's real file has not been run yet** (no internet in the build sandbox). |
| Differential harness vs Bitcoin Core regtest | Written, **not yet run against a real node**. The build sandbox had no Bitcoin Core. Plumbing was tested with a self-backend only. |
| Taproot / tapscript (BIP341/342) | **Not implemented.** Raises `Unsupported` instead of guessing. |
| Signature paths vs Core's own vectors | **Not yet validated.** Only self-consistency tests. Next step: import Core's `script_tests.json`. |

A first real run may show mismatches caused by *my* bugs or by policy differences. Triage each one before
claiming anything.

## Quick start

```bash
python -m unittest discover -s tests            # unit tests
python -m scriptlab run "2 3 ADD 5 EQUAL"       # stack trace
python -m scriptlab fuzz --dry-run --count 500  # harness plumbing, no Core needed
bash scripts/fetch_vectors.sh                   # download + run Bitcoin Core's own script_tests.json

scripts/regtest.sh                              # needs Bitcoin Core installed; regtest only
python -m scriptlab fuzz --count 2000 --seed 1 --cli-arg=-regtest --cli-arg=-datadir=$HOME/.scriptlab-regtest
python -m scriptlab fuzz --count 2000 --seed 1 --flags consensus ...   # compare consensus-only flags too
```

Mismatches are written to `mismatches/*.jsonl` (script asm and hex, witness, locktime, both verdicts).

## How the differential test works

1. A seeded generator builds a witness script. Most are *guided*: each fragment is kept only if scriptlab can
   execute it, so about two thirds of cases pass and both engines get exercised. The rest are pure random to
   hit error paths.
2. The harness funds many P2WSH outputs in one regtest transaction, mines a block, builds one spend per case.
3. Core judges each spend with `testmempoolaccept`; scriptlab judges the same spend independently.
4. Only "script-verify-flag" rejections count as script failures. Other rejections are reported as harness errors.

## Known limitations (read before trusting a result)

- **Policy vs consensus.** `testmempoolaccept` applies Core's policy flags. Use `--flags standard` for that, and
  `--flags consensus` to see which differences are policy only. Core versions differ, so verify on yours.
- Signature parsing is strict BIP66 DER. Core's lax parser accepts a few pre-BIP66 encodings. This only matters
  when DERSIG is off.
- Generated cases avoid valid signatures (it never signs), so signature *verification* is covered by unit tests only.
- Only Python-visible behaviour is compared: accept or reject. Error-reason strings are saved but not compared.

## Responsible disclosure

If a mismatch turns out to be a real consensus-relevant bug in Bitcoin Core, **do not open a public issue**.
Follow Bitcoin Core's security policy (`SECURITY.md` in the repository) and report privately first.
Test only on regtest.

## Roadmap

1. Run `scripts/fetch_vectors.sh`, then fix every failure. Core's vectors embed real signatures, so they also check the sighash code.
2. Run on regtest, triage every mismatch (`docs/TRIAGE.md`), log them in `docs/FINDINGS.md`.
3. Add `tx_valid.json` / `tx_invalid.json` support.
4. Add Taproot and tapscript.
5. Add scriptlab as a module for the bitcoinfuzz project, or propose it there.

## Layout

```
scriptlab/        opcodes, script, hashes, ecc, tx, interpreter, generator, backends, difftest, vectors, cli
tests/            unit tests
vectors/          hand-written sample in Core's vector format
scripts/          regtest.sh, fetch_vectors.sh
docs/             ARCHITECTURE.md, TRIAGE.md, FINDINGS.md
.github/          CI workflow, issue template
```
