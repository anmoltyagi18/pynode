# Architecture

```
opcodes.py     opcode table, names, disabled set
script.py      op parsing, ScriptNum, push encodings, FindAndDelete, two assemblers (friendly + Core-compatible)
hashes.py      sha256/hash160/hash256, RIPEMD-160 (pure-Python fallback)
ecc.py         secp256k1 point math, ECDSA verify (+ test-only signer), pubkey parsing incl. hybrid keys
tx.py          transaction (de)serialization, txid, legacy sighash, BIP143 sighash
interpreter.py eval_script (opcode loop), verify_script (P2SH, witness programs), flag sets, TxChecker
generator.py   seeded random + interpreter-guided case generator
backends.py    RegtestBackend (bitcoin-cli) and SelfBackend (plumbing tests)
difftest.py    the comparison loop and mismatch records
vectors.py     runner for Bitcoin Core's script_tests.json format
cli.py         `run`, `fuzz`, `vectors`
```

## Design choices

- **Faithful to Core, not clever.** `eval_script` mirrors Core's `EvalScript`: the same check order, the same error
  names, so error codes can be compared with Core's vectors.
- **Flags are plain strings** (`"P2SH"`, `"MINIMALIF"`, ...) in a frozenset. `STANDARD_FLAGS` and `CONSENSUS_FLAGS`
  mirror Core's policy and consensus sets.
- **Unsupported means loud.** Taproot raises `Unsupported`; callers skip those cases instead of guessing.
- **Guided generation.** A purely random script almost never executes. The generator keeps a fragment only if the
  interpreter can run it, so both engines are exercised. This biases generation toward *our* behaviour; the 25% pure-random
  share and Core's own vectors counter that.

## Differential loop

generate cases -> fund P2WSH outputs in one regtest tx -> mine -> build one spend per case ->
our verdict vs `testmempoolaccept` -> record disagreements.
