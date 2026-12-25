"""Random script/witness generation for differential testing. Seeded, so every case is reproducible."""
import random
from dataclasses import dataclass
from typing import List

from .interpreter import STANDARD_FLAGS, WITNESS_V0, TxChecker, eval_script
from .opcodes import OPCODES
from .script import ScriptError, cast_to_bool, num_encode, push_minimal, push_raw
from .tx import Tx, TxIn, TxOut

_O = OPCODES
STACK_OPS = ["OP_DUP", "OP_DROP", "OP_2DUP", "OP_3DUP", "OP_2DROP", "OP_2OVER", "OP_2ROT", "OP_2SWAP",
             "OP_IFDUP", "OP_DEPTH", "OP_NIP", "OP_OVER", "OP_PICK", "OP_ROLL", "OP_ROT", "OP_SWAP",
             "OP_TUCK", "OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_SIZE"]
MATH_OPS = ["OP_1ADD", "OP_1SUB", "OP_NEGATE", "OP_ABS", "OP_NOT", "OP_0NOTEQUAL", "OP_ADD", "OP_SUB",
            "OP_BOOLAND", "OP_BOOLOR", "OP_NUMEQUAL", "OP_NUMEQUALVERIFY", "OP_NUMNOTEQUAL",
            "OP_LESSTHAN", "OP_GREATERTHAN", "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL",
            "OP_MIN", "OP_MAX", "OP_WITHIN"]
EQ_OPS = ["OP_EQUAL", "OP_EQUALVERIFY", "OP_VERIFY"]
HASH_OPS = ["OP_RIPEMD160", "OP_SHA1", "OP_SHA256", "OP_HASH160", "OP_HASH256"]
TIME_OPS = ["OP_CHECKLOCKTIMEVERIFY", "OP_CHECKSEQUENCEVERIFY"]
NOP_OPS = ["OP_NOP", "OP_NOP1", "OP_NOP4", "OP_NOP5", "OP_NOP10"]
SIG_OPS = ["OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKMULTISIG", "OP_CHECKMULTISIGVERIFY", "OP_CODESEPARATOR"]
ODD_OPS = ["OP_CAT", "OP_MUL", "OP_2MUL", "OP_RESERVED", "OP_VER", "OP_RESERVED1", "OP_RETURN", "OP_VERIF"]


def rand_push(rng: random.Random) -> bytes:
    r = rng.random()
    if r < 0.45:
        return bytes([rng.choice([0, 1, 2, 3, 4, 5, 8, 16, 0x7F, 0x80, 0x81, 0xFF])] if r < 0.2 else [rng.randrange(256)])
    if r < 0.75:
        return bytes(rng.randrange(256) for _ in range(rng.randint(2, 5)))
    if r < 0.85:
        return b"\x00" * rng.randint(1, 5) + (b"\x80" if rng.random() < 0.5 else b"")
    if r < 0.93:
        return bytes(rng.randrange(256) for _ in range(rng.choice([20, 32, 33, 65])))
    return bytes(rng.randrange(256) for _ in range(rng.choice([519, 520, 521])))


def _emit_push(rng, data: bytes) -> bytes:
    return push_minimal(data) if rng.random() < 0.85 else push_raw(data)


TIME_NUMS = [0, 1, 2, 49, 50, 51, 499999999, 500000000, 0x7FFFFFFF, 0x80000000, 0x80000007, 0x400001, -1]


def _one(rng, depth: int) -> bytes:
    r = rng.random()
    if r < 0.28:
        return _emit_push(rng, rand_push(rng))
    if r < 0.38:
        return bytes([rng.choice([0x00, 0x4F] + list(range(0x51, 0x61)))])
    if r < 0.50:
        return bytes([_O[rng.choice(STACK_OPS)]])
    if r < 0.64:
        return bytes([_O[rng.choice(MATH_OPS)]])
    if r < 0.72:
        return bytes([_O[rng.choice(EQ_OPS)]])
    if r < 0.78:
        return bytes([_O[rng.choice(HASH_OPS)]])
    if r < 0.83:
        n = rng.choice(TIME_NUMS)
        return push_minimal(num_encode(n)) + bytes([_O[rng.choice(TIME_OPS)]]) + \
            (b"\x75" if rng.random() < 0.7 else b"")
    if r < 0.86:
        return bytes([_O[rng.choice(NOP_OPS)]])
    if r < 0.90:
        return bytes([_O[rng.choice(SIG_OPS)]])
    if r < 0.925:
        return bytes([_O[rng.choice(ODD_OPS)]])
    if r < 0.935:
        return bytes([rng.randrange(0xBA, 0x100)])
    if depth >= 3:
        return b""
    out = bytearray([_O[rng.choice(["OP_IF", "OP_NOTIF"])]])
    out += _gen_block(rng, depth + 1, rng.randint(0, 4))
    if rng.random() < 0.6:
        out.append(_O["OP_ELSE"])
        out += _gen_block(rng, depth + 1, rng.randint(0, 4))
    if rng.random() < 0.97:
        out.append(_O["OP_ENDIF"])
    return bytes(out)


def _gen_block(rng, depth: int, n: int) -> bytes:
    return b"".join(_one(rng, depth) for _ in range(n))


def _guided(rng, items, locktime, sequence, flags) -> bytes:
    """Grow a script one fragment at a time, keeping only fragments scriptlab can execute.
    Most output therefore *runs*, which is what makes a differential test informative."""
    tx = Tx(2, [TxIn(b"\x01" * 32, 0, b"", sequence, [])], [TxOut(1, b"")], locktime)
    chk = TxChecker(tx, 0, 100_000)
    script, stack = b"", list(items)
    for _ in range(rng.randint(1, 16)):
        for _attempt in range(8):
            cand = _one(rng, 0)
            if not cand:
                continue
            st = list(items)
            try:
                eval_script(st, script + cand, flags, chk, WITNESS_V0)
            except ScriptError:
                continue
            script, stack = script + cand, st
            break
    if rng.random() < 0.9:                      # finish with exactly one true item (clean stack)
        fin = bytes([_O["OP_NIP"]]) * max(len(stack) - 1, 0)
        if not stack:
            fin = bytes([_O["OP_1"]])
        elif not cast_to_bool(stack[-1]):
            fin += bytes([_O["OP_DROP"], _O["OP_1"]])
        script += fin
    return script


@dataclass
class Case:
    witness_script: bytes
    items: List[bytes]
    locktime: int
    sequence: int


def gen_case(rng: random.Random, flags=STANDARD_FLAGS) -> Case:
    locktime = rng.choice([0, 0, 50])
    sequence = rng.choice([0xFFFFFFFE, 0xFFFFFFFE, 0x80000007])
    items = [rand_push(rng) for _ in range(rng.choice([0, 0, 1, 1, 2, 3, 4]))]
    if rng.random() < 0.25:                     # 25%: pure random, mostly invalid, exercises error paths
        script = _gen_block(rng, 0, rng.randint(1, 14))
        if rng.random() < 0.5:
            script += bytes([_O["OP_1"]])
    else:
        script = _guided(rng, items, locktime, sequence, flags)
    return Case(script or bytes([_O["OP_1"]]), items, locktime, sequence)
