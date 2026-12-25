"""Backends that can fund P2WSH outputs and say whether a spend passes script validation.

RegtestBackend  talks to a real Bitcoin Core regtest node through bitcoin-cli.
SelfBackend     answers with scriptlab's own interpreter. It exists to test the harness plumbing
                (tx construction, serialization round-trips); it can never reveal a real mismatch.
"""
import json
import subprocess
from typing import Dict, List, Tuple

from .interpreter import TxChecker, verify_ok
from .tx import Tx, TxOut


class Backend:
    def ready(self) -> None: ...
    def fund(self, spks: List[bytes], amount: int) -> Tuple[bytes, int]:
        """Create one output per spk. Returns (txid_internal_bytes, first_vout)."""
        raise NotImplementedError

    def test_spend(self, raw_hex: str) -> Tuple[bool, str]:
        """Returns (allowed, reject_reason)."""
        raise NotImplementedError


class RegtestBackend(Backend):
    def __init__(self, cli_path="bitcoin-cli", cli_args=("-regtest",), wallet="difftest"):
        self.base = [cli_path, *cli_args]
        self.wallet = wallet
        self.mine_addr = None

    def _run(self, *args, wallet=True, parse=True):
        cmd = self.base + ([f"-rpcwallet={self.wallet}"] if wallet else []) + [str(a) for a in args]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            raise SystemExit(f"'{self.base[0]}' not found. Install Bitcoin Core and start regtest "
                             f"(see scripts/regtest.sh), or pass --cli-path. Use --dry-run to test without Core.")
        if p.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd[:6])}... failed: {p.stderr.strip() or p.stdout.strip()}")
        out = p.stdout.strip()
        if not parse:
            return out
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def ready(self):
        loaded = self._run("listwallets", wallet=False)
        if self.wallet not in loaded:
            try:
                self._run("loadwallet", self.wallet, wallet=False)
            except RuntimeError:
                self._run("createwallet", self.wallet, wallet=False)
        self.mine_addr = self._run("getnewaddress", parse=False)
        if float(self._run("getbalance", parse=False)) < 1.0:
            self._run("generatetoaddress", 101, self.mine_addr)

    def fund(self, spks, amount):
        tx = Tx(version=2, vin=[], vout=[TxOut(amount, s) for s in spks])
        funded = self._run("fundrawtransaction", tx.serialize(witness=False).hex(),
                           json.dumps({"changePosition": len(spks)}), "false")
        signed = self._run("signrawtransactionwithwallet", funded["hex"])
        if not signed.get("complete"):
            raise RuntimeError(f"funding tx not fully signed: {signed}")
        txid = self._run("sendrawtransaction", signed["hex"], parse=False)
        self._run("generatetoaddress", 1, self.mine_addr)
        return bytes.fromhex(txid)[::-1], 0

    def test_spend(self, raw_hex):
        res = self._run("testmempoolaccept", json.dumps([raw_hex]))[0]
        return bool(res["allowed"]), res.get("reject-reason", res.get("reject_reason", ""))


class SelfBackend(Backend):
    def __init__(self, flags):
        self.flags, self.coins, self.n = flags, {}, 0

    def fund(self, spks, amount):
        self.n += 1
        txid = self.n.to_bytes(32, "little")
        for i, s in enumerate(spks):
            self.coins[(txid, i)] = (s, amount)
        return txid, 0

    def test_spend(self, raw_hex):
        tx = Tx.parse(bytes.fromhex(raw_hex))
        assert tx.serialize().hex() == raw_hex, "serialization round-trip failed"
        i = tx.vin[0]
        spk, amount = self.coins[(i.prevout_hash, i.prevout_n)]
        ok, err = verify_ok(i.script_sig, spk, i.witness, self.flags, TxChecker(tx, 0, amount))
        return ok, "" if ok else f"mandatory-script-verify-flag-failed ({err})"
