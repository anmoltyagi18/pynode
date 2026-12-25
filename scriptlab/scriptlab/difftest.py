"""Differential testing loop: scriptlab's interpreter vs. a backend (normally Bitcoin Core regtest)."""
import json
import random
import time
from collections import Counter
from pathlib import Path

from .generator import Case, gen_case
from .hashes import sha256
from .interpreter import CONSENSUS_FLAGS, STANDARD_FLAGS, TxChecker, verify_ok
from .script import Unsupported, disassemble
from .tx import Tx, TxIn, TxOut

FUND_AMOUNT = 100_000
OUT_AMOUNT = 90_000
DUMMY_OUT = b"\x00\x14" + b"\x11" * 20


def flag_set(name: str):
    return {"standard": STANDARD_FLAGS, "consensus": CONSENSUS_FLAGS}[name]


def p2wsh(script: bytes) -> bytes:
    return b"\x00\x20" + sha256(script)


def build_spend(prev_txid: bytes, vout: int, case: Case) -> Tx:
    return Tx(version=2,
              vin=[TxIn(prev_txid, vout, b"", case.sequence, [*case.items, case.witness_script])],
              vout=[TxOut(OUT_AMOUNT, DUMMY_OUT)], locktime=case.locktime)


def own_verdict(tx: Tx, spk: bytes, flags):
    try:
        ok, err = verify_ok(b"", spk, tx.vin[0].witness, flags, TxChecker(tx, 0, FUND_AMOUNT))
    except Unsupported as e:
        return None, f"unsupported: {e}"
    return ok, err


def run(backend, count, seed, flags_name="standard", batch=40, out_dir="mismatches", log=print):
    flags = flag_set(flags_name)
    rng = random.Random(seed)
    out = Path(out_dir)
    stats = Counter()
    errors = Counter()
    mismatches = []
    backend.ready()
    t0 = time.time()
    done = 0
    while done < count:
        cases = [gen_case(rng) for _ in range(min(batch, count - done))]
        spks = [p2wsh(c.witness_script) for c in cases]
        txid, first = backend.fund(spks, FUND_AMOUNT)
        for k, (case, spk) in enumerate(zip(cases, spks)):
            tx = build_spend(txid, first + k, case)
            mine, err = own_verdict(tx, spk, flags)
            if mine is None:
                stats["skipped_unsupported"] += 1
                continue
            allowed, reason = backend.test_spend(tx.serialize().hex())
            script_reject = "script-verify-flag" in reason
            if not allowed and not script_reject:
                stats["harness_error"] += 1
                errors[reason] += 1
                continue
            theirs = allowed
            stats["both_accept" if mine and theirs else "both_reject" if not mine and not theirs else "MISMATCH"] += 1
            if mine != theirs:
                rec = {"case_index": done + k, "seed": seed, "flags": flags_name,
                       "witness_script_hex": case.witness_script.hex(),
                       "witness_script_asm": disassemble(case.witness_script),
                       "witness_items_hex": [i.hex() for i in case.items],
                       "locktime": case.locktime, "sequence": case.sequence,
                       "scriptlab": "accept" if mine else f"reject ({err})",
                       "backend": "accept" if theirs else f"reject ({reason})"}
                mismatches.append(rec)
        done += len(cases)
        log(f"[{done}/{count}] {dict(stats)}  ({time.time() - t0:.0f}s)")
    if mismatches:
        out.mkdir(exist_ok=True)
        path = out / f"mismatches_seed{seed}_{flags_name}.jsonl"
        path.write_text("\n".join(json.dumps(m) for m in mismatches) + "\n")
        log(f"wrote {len(mismatches)} mismatch(es) to {path}")
    if errors:
        log("harness errors (not script failures) by reason:")
        for r, c in errors.most_common(5):
            log(f"   {c} x {r}")
    return stats, mismatches
