#!/usr/bin/env bash
# Download Bitcoin Core's own script test vectors (needs internet) and run them.
set -euo pipefail
mkdir -p vectors
curl -fsSL -o vectors/script_tests.json \
  https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/test/data/script_tests.json
python -m scriptlab vectors vectors/script_tests.json
