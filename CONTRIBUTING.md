# Contributing

1. `python -m unittest discover -s tests` must pass. There are no third-party dependencies; please keep it that way.
2. Any change to consensus-relevant behaviour needs a test, ideally a Core-format vector in `vectors/`.
3. When you fix a bug found by the differential test, add the minimal failing case as a regression test.
4. Don't claim a Bitcoin Core bug in public. See `SECURITY.md`.
