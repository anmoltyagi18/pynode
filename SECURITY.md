# Security and responsible disclosure

**Bugs in scriptlab itself** (wrong verdicts, crashes): open a normal issue.

**If scriptlab appears to reveal a bug in Bitcoin Core or another Bitcoin implementation:**

1. Do not publish the details, the failing script or a proof of concept.
2. Reproduce it on regtest only. Never test against mainnet, testnet nodes you don't run, or other people's nodes.
3. Report privately following the target project's own policy (for Bitcoin Core, see `SECURITY.md` in
   https://github.com/bitcoin/bitcoin). Include Core version, flags, and the exact script and witness.
4. Wait for the maintainers to confirm and fix before disclosing publicly.

Most mismatches will be bugs in scriptlab or differences between policy and consensus rules. Rule those out first.
