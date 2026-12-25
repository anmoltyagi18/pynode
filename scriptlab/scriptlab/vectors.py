"""Runner for Bitcoin Core's script_tests.json format.

Core's file lives at src/test/data/script_tests.json in the bitcoin/bitcoin repository
(scripts/fetch_vectors.sh downloads it). Entry layouts:

    [scriptSig_asm, scriptPubKey_asm, "FLAG,FLAG", "EXPECTED_ERROR", "comment"]
    [[wit_hex, ..., amount_in_BTC], scriptSig_asm, scriptPubKey_asm, "FLAGS", "EXPECTED", "comment"]

Each vector is run on Core's standard harness transactions: a crediting tx that pays `scriptPubKey`
and a spending tx that spends it, so signatures embedded in Core's vectors verify only if our
sighash and signature code are right. That makes this the strongest independent check we have.
"""
import json
from collections import Counter
from pathlib import Path

from .interpreter import TxChecker, verify_ok
from .script import Unsupported, assemble_core
from .tx import Tx, TxIn, TxOut

KNOWN_FLAGS = {
    "P2SH", "STRICTENC", "DERSIG", "LOW_S", "SIGPUSHONLY", "MINIMALDATA", "NULLDUMMY",
    "DISCOURAGE_UPGRADABLE_NOPS", "CLEANSTACK", "MINIMALIF", "NULLFAIL", "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY", "WITNESS", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", "WITNESS_PUBKEYTYPE",
    "CONST_SCRIPTCODE",
}
UNSUPPORTED_FLAGS = {"TAPROOT", "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION", "DISCOURAGE_OP_SUCCESS",
                     "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"}


def build_txs(script_sig: bytes, spk: bytes, witness, amount: int):
    credit = Tx(1, [TxIn(b"\x00" * 32, 0xFFFFFFFF, b"\x00\x00", 0xFFFFFFFF)], [TxOut(amount, spk)], 0)
    txid = bytes.fromhex(credit.txid())[::-1]
    spend = Tx(1, [TxIn(txid, 0, script_sig, 0xFFFFFFFF, list(witness))], [TxOut(amount, b"")], 0)
    return credit, spend


def run_entry(entry):
    """Returns (status, detail). status is 'pass', 'fail' or 'skip'."""
    witness, amount = [], 0
    if entry and isinstance(entry[0], list):
        wit = entry[0]
        amount = int(round(float(wit[-1]) * 100_000_000))
        witness = [bytes.fromhex(x) for x in wit[:-1]]
        entry = entry[1:]
    if len(entry) < 4:
        return "skip", "malformed entry"
    sig_asm, spk_asm, flag_str, expected = entry[0], entry[1], entry[2], entry[3]
    names = {f for f in flag_str.split(",") if f and f != "NONE"}
    if names & UNSUPPORTED_FLAGS:
        return "skip", "taproot-related flag"
    try:
        script_sig, spk = assemble_core(sig_asm), assemble_core(spk_asm)
    except ValueError as e:
        return "skip", f"asm parse: {e}"
    _, spend = build_txs(script_sig, spk, witness, amount)
    try:
        ok, err = verify_ok(script_sig, spk, witness, frozenset(names & KNOWN_FLAGS), TxChecker(spend, 0, amount))
    except Unsupported as e:
        return "skip", str(e)
    got = "OK" if ok else err
    if got == expected:
        return "pass", ""
    return "fail", f"expected {expected}, got {got}"


def run_file(path, verbose=False, log=print):
    data = json.loads(Path(path).read_text())
    counts, failures, skips = Counter(), [], Counter()
    for n, entry in enumerate(data):
        if not isinstance(entry, list) or (len(entry) == 1 and isinstance(entry[0], str)):
            continue                                    # comment line
        status, detail = run_entry(entry)
        counts[status] += 1
        if status == "fail":
            failures.append((n, entry, detail))
        elif status == "skip":
            skips[detail] += 1
    log(f"{path}: {dict(counts)}")
    for reason, c in skips.most_common():
        log(f"   skipped {c}: {reason}")
    for n, entry, detail in failures[: (len(failures) if verbose else 15)]:
        log(f"   FAIL #{n}: {detail}\n        {json.dumps(entry)[:300]}")
    if len(failures) > 15 and not verbose:
        log(f"   ... and {len(failures) - 15} more (use --verbose)")
    return counts, failures
