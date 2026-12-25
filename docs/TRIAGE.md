# Triage guide: what to do with a mismatch

1. **Re-run with `--flags consensus`.** If it disappears, it was policy, not consensus. Expected and not a bug.
2. **Shrink the case.** Remove opcodes until the disagreement stays but the script is minimal.
3. **Check your own engine first.** Compare against the Core source for that opcode (`src/script/interpreter.cpp`).
4. **Check the harness.** Non-script rejections are counted as harness errors, not mismatches. Make sure the funding
   output really matches the script you think it does.
5. **Only if Core still looks wrong:** reproduce on a clean regtest node, then follow `SECURITY.md`. Do not post publicly.
6. If it was your bug: fix it and add the minimal case to `tests/` as a regression test.

Keep a log of resolved mismatches in `docs/FINDINGS.md` (what it was, who was wrong, the fix).
