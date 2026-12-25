#!/usr/bin/env bash
# Start a throwaway Bitcoin Core regtest node for scriptlab. Regtest only: never use real funds or mainnet.
set -euo pipefail
DATADIR="${1:-$HOME/.scriptlab-regtest}"
mkdir -p "$DATADIR"
bitcoind -regtest -daemon -datadir="$DATADIR" -fallbackfee=0.0001 -server=1
for i in $(seq 1 30); do
  bitcoin-cli -regtest -datadir="$DATADIR" getblockchaininfo >/dev/null 2>&1 && break
  sleep 1
done
echo "regtest node is up. Run:"
echo "  python -m scriptlab fuzz --count 400 --cli-arg=-regtest --cli-arg=-datadir=$DATADIR"
echo "Stop it with: bitcoin-cli -regtest -datadir=$DATADIR stop"
