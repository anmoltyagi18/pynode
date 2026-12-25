"""Bitcoin Script interpreter: legacy, P2SH and native SegWit v0. Taproot is NOT implemented."""
from typing import Callable, List, Optional

from . import ecc
from .hashes import hash160, hash256, ripemd160, sha1, sha256
from .opcodes import DISABLED
from .script import (ScriptError, Unsupported, cast_to_bool, check_minimal_push, find_and_delete,
                     is_push_only, iter_ops, num_decode, num_encode, push_raw)
from .tx import Tx, bip143_sighash, legacy_sighash

BASE, WITNESS_V0 = "base", "witness_v0"
MAX_SCRIPT_SIZE, MAX_STACK_SIZE, MAX_OPS, MAX_ELEMENT, MAX_PUBKEYS = 10000, 1000, 201, 520, 20

CONSENSUS_FLAGS = frozenset({"P2SH", "DERSIG", "NULLDUMMY", "CHECKLOCKTIMEVERIFY",
                             "CHECKSEQUENCEVERIFY", "WITNESS"})
STANDARD_FLAGS = CONSENSUS_FLAGS | frozenset({
    "STRICTENC", "MINIMALDATA", "DISCOURAGE_UPGRADABLE_NOPS", "CLEANSTACK", "MINIMALIF", "NULLFAIL",
    "LOW_S", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", "WITNESS_PUBKEYTYPE", "CONST_SCRIPTCODE"})

TRUE, FALSE = b"\x01", b""


def _bool(v: bool) -> bytes:
    return TRUE if v else FALSE


# ------------------------------------------------------------ signature checking

def is_valid_sig_encoding(sig: bytes) -> bool:
    """BIP66 strict DER (applied to the signature including the trailing hash-type byte)."""
    if len(sig) < 9 or len(sig) > 73 or sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return False
    len_r = sig[3]
    if 5 + len_r >= len(sig):
        return False
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != len(sig):
        return False
    if sig[2] != 0x02 or len_r == 0 or sig[4] & 0x80:
        return False
    if len_r > 1 and sig[4] == 0 and not sig[5] & 0x80:
        return False
    if sig[len_r + 4] != 0x02 or len_s == 0 or sig[len_r + 6] & 0x80:
        return False
    if len_s > 1 and sig[len_r + 6] == 0 and not sig[len_r + 7] & 0x80:
        return False
    return True


def _parse_rs(sig: bytes):
    len_r = sig[3]
    r = int.from_bytes(sig[4:4 + len_r], "big")
    s = int.from_bytes(sig[len_r + 6:len_r + 6 + sig[len_r + 5]], "big")
    return r, s


def _check_sig_encoding(sig: bytes, flags) -> None:
    if not sig:
        return
    if flags & {"DERSIG", "LOW_S", "STRICTENC"} and not is_valid_sig_encoding(sig):
        raise ScriptError("SIG_DER")
    if "LOW_S" in flags and _parse_rs(sig)[1] > ecc.HALF_N:
        raise ScriptError("SIG_HIGH_S")
    if "STRICTENC" in flags and (sig[-1] & ~0x80) not in (1, 2, 3):
        raise ScriptError("SIG_HASHTYPE")


def _check_pubkey_encoding(pk: bytes, flags, sigversion) -> None:
    compressed = len(pk) == 33 and pk[0] in (2, 3)
    if "STRICTENC" in flags and not (compressed or (len(pk) == 65 and pk[0] == 4)):
        raise ScriptError("PUBKEYTYPE")
    if "WITNESS_PUBKEYTYPE" in flags and sigversion == WITNESS_V0 and not compressed:
        raise ScriptError("WITNESS_PUBKEYTYPE")


class SigChecker:
    """Default checker: every signature and lock-time check fails."""

    def check_sig(self, sig, pubkey, script_code, sigversion, flags) -> bool:
        return False

    def check_locktime(self, n: int) -> bool:
        return False

    def check_sequence(self, n: int) -> bool:
        return False


class TxChecker(SigChecker):
    def __init__(self, tx: Tx, idx: int, amount: int = 0):
        self.tx, self.idx, self.amount = tx, idx, amount

    def check_sig(self, sig, pubkey, script_code, sigversion, flags) -> bool:
        if not sig:
            return False
        pt = ecc.pubkey_parse(pubkey)
        if pt is None or not is_valid_sig_encoding(sig):
            return False          # known gap: Core's lax-DER parser accepts some non-BIP66 encodings
        hash_type = sig[-1]
        if sigversion == BASE:
            digest = legacy_sighash(self.tx, self.idx, script_code, hash_type)
        else:
            digest = bip143_sighash(self.tx, self.idx, script_code, self.amount, hash_type)
        r, s = _parse_rs(sig)
        return ecc.ecdsa_verify(pt, digest, r, s)

    def check_locktime(self, n: int) -> bool:
        tx = self.tx
        if (tx.locktime < 500_000_000) != (n < 500_000_000):
            return False
        if n > tx.locktime:
            return False
        return tx.vin[self.idx].sequence != 0xFFFFFFFF

    def check_sequence(self, n: int) -> bool:
        tx = self.tx
        seq = tx.vin[self.idx].sequence
        if tx.version < 2 or seq & (1 << 31):
            return False
        type_flag, mask = 1 << 22, 0x0000FFFF
        lt_mask = type_flag | mask
        tx_m, n_m = seq & lt_mask, n & lt_mask
        if not ((tx_m < type_flag and n_m < type_flag) or (tx_m >= type_flag and n_m >= type_flag)):
            return False
        return n_m <= tx_m


# ------------------------------------------------------------------- evaluation

def eval_script(stack: List[bytes], script: bytes, flags, checker: SigChecker, sigversion: str = BASE,
                trace: Optional[Callable] = None) -> None:
    """Run `script` on `stack` (mutated in place). Raises ScriptError on failure."""
    if len(script) > MAX_SCRIPT_SIZE:
        raise ScriptError("SCRIPT_SIZE")
    flags = frozenset(flags)
    minimal = "MINIMALDATA" in flags
    alt: List[bytes] = []
    cond: List[bool] = []
    nops = codesep = step = 0

    def need(n):
        if len(stack) < n:
            raise ScriptError("INVALID_STACK_OPERATION")

    def num(v, size=4):
        return num_decode(v, size, minimal)

    for opcode, data, end in iter_ops(script):
        executing = all(cond)
        if data is not None and len(data) > MAX_ELEMENT:
            raise ScriptError("PUSH_SIZE")
        if opcode > 0x60:
            nops += 1
            if nops > MAX_OPS:
                raise ScriptError("OP_COUNT")
        if opcode in DISABLED:
            raise ScriptError("DISABLED_OPCODE")
        if opcode == 0xAB and sigversion == BASE and "CONST_SCRIPTCODE" in flags:
            raise ScriptError("OP_CODESEPARATOR")

        if executing and opcode <= 0x4E:
            if minimal and not check_minimal_push(data, opcode):
                raise ScriptError("MINIMALDATA")
            stack.append(data)
        elif executing or 0x63 <= opcode <= 0x68:
            op = opcode
            if op == 0x4F or 0x51 <= op <= 0x60:
                stack.append(num_encode(-1 if op == 0x4F else op - 0x50))
            elif op in (0x61, 0xB0, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9):          # NOPs
                if op != 0x61 and "DISCOURAGE_UPGRADABLE_NOPS" in flags:
                    raise ScriptError("DISCOURAGE_UPGRADABLE_NOPS")
            elif op == 0xB1:                                                           # CLTV
                if "CHECKLOCKTIMEVERIFY" not in flags:
                    if "DISCOURAGE_UPGRADABLE_NOPS" in flags:
                        raise ScriptError("DISCOURAGE_UPGRADABLE_NOPS")
                else:
                    need(1)
                    n = num(stack[-1], 5)
                    if n < 0:
                        raise ScriptError("NEGATIVE_LOCKTIME")
                    if not checker.check_locktime(n):
                        raise ScriptError("UNSATISFIED_LOCKTIME")
            elif op == 0xB2:                                                           # CSV
                if "CHECKSEQUENCEVERIFY" not in flags:
                    if "DISCOURAGE_UPGRADABLE_NOPS" in flags:
                        raise ScriptError("DISCOURAGE_UPGRADABLE_NOPS")
                else:
                    need(1)
                    n = num(stack[-1], 5)
                    if n < 0:
                        raise ScriptError("NEGATIVE_LOCKTIME")
                    if not n & (1 << 31) and not checker.check_sequence(n):
                        raise ScriptError("UNSATISFIED_LOCKTIME")
            elif op in (0x63, 0x64):                                                   # IF / NOTIF
                val = False
                if executing:
                    if not stack:
                        raise ScriptError("UNBALANCED_CONDITIONAL")
                    v = stack[-1]
                    if sigversion == WITNESS_V0 and "MINIMALIF" in flags:
                        if len(v) > 1 or (len(v) == 1 and v[0] != 1):
                            raise ScriptError("MINIMALIF")
                    val = cast_to_bool(v)
                    if op == 0x64:
                        val = not val
                    stack.pop()
                cond.append(val)
            elif op == 0x67:                                                           # ELSE
                if not cond:
                    raise ScriptError("UNBALANCED_CONDITIONAL")
                cond[-1] = not cond[-1]
            elif op == 0x68:                                                           # ENDIF
                if not cond:
                    raise ScriptError("UNBALANCED_CONDITIONAL")
                cond.pop()
            elif op == 0x69:                                                           # VERIFY
                need(1)
                if not cast_to_bool(stack[-1]):
                    raise ScriptError("VERIFY")
                stack.pop()
            elif op == 0x6A:
                raise ScriptError("OP_RETURN")
            elif op == 0x6B:
                need(1)
                alt.append(stack.pop())
            elif op == 0x6C:
                if not alt:
                    raise ScriptError("INVALID_ALTSTACK_OPERATION")
                stack.append(alt.pop())
            elif op == 0x6D:
                need(2)
                del stack[-2:]
            elif op == 0x6E:
                need(2)
                stack.extend(stack[-2:])
            elif op == 0x6F:
                need(3)
                stack.extend(stack[-3:])
            elif op == 0x70:
                need(4)
                stack.extend(stack[-4:-2])
            elif op == 0x71:
                need(6)
                stack[-6:] = stack[-4:] + stack[-6:-4]
            elif op == 0x72:
                need(4)
                stack[-4:] = stack[-2:] + stack[-4:-2]
            elif op == 0x73:
                need(1)
                if cast_to_bool(stack[-1]):
                    stack.append(stack[-1])
            elif op == 0x74:
                stack.append(num_encode(len(stack)))
            elif op == 0x75:
                need(1)
                stack.pop()
            elif op == 0x76:
                need(1)
                stack.append(stack[-1])
            elif op == 0x77:
                need(2)
                del stack[-2]
            elif op == 0x78:
                need(2)
                stack.append(stack[-2])
            elif op in (0x79, 0x7A):                                                   # PICK / ROLL
                need(2)
                n = num(stack.pop())
                if n < 0 or n >= len(stack):
                    raise ScriptError("INVALID_STACK_OPERATION")
                v = stack[-n - 1]
                if op == 0x7A:
                    del stack[-n - 1]
                stack.append(v)
            elif op == 0x7B:
                need(3)
                stack[-3:] = stack[-2:] + stack[-3:-2]
            elif op == 0x7C:
                need(2)
                stack[-2:] = [stack[-1], stack[-2]]
            elif op == 0x7D:
                need(2)
                stack.insert(-2, stack[-1])
            elif op == 0x82:
                need(1)
                stack.append(num_encode(len(stack[-1])))
            elif op in (0x87, 0x88):                                                   # EQUAL
                need(2)
                eq = stack[-1] == stack[-2]
                del stack[-2:]
                if op == 0x87:
                    stack.append(_bool(eq))
                elif not eq:
                    raise ScriptError("EQUALVERIFY")
            elif op in (0x8B, 0x8C, 0x8F, 0x90, 0x91, 0x92):                           # unary math
                need(1)
                n = num(stack.pop())
                r = {0x8B: n + 1, 0x8C: n - 1, 0x8F: -n, 0x90: abs(n),
                     0x91: int(n == 0), 0x92: int(n != 0)}[op]
                stack.append(num_encode(r))
            elif 0x93 <= op <= 0x9E or op in (0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4):     # binary math
                need(2)
                a, b = num(stack[-2]), num(stack[-1])
                del stack[-2:]
                r = {0x93: lambda: a + b, 0x94: lambda: a - b,
                     0x9A: lambda: int(a != 0 and b != 0), 0x9B: lambda: int(a != 0 or b != 0),
                     0x9C: lambda: int(a == b), 0x9D: lambda: int(a == b), 0x9E: lambda: int(a != b),
                     0x9F: lambda: int(a < b), 0xA0: lambda: int(a > b), 0xA1: lambda: int(a <= b),
                     0xA2: lambda: int(a >= b), 0xA3: lambda: min(a, b), 0xA4: lambda: max(a, b)}[op]()
                if op == 0x9D:
                    if not r:
                        raise ScriptError("NUMEQUALVERIFY")
                else:
                    stack.append(num_encode(r))
            elif op == 0xA5:                                                           # WITHIN
                need(3)
                x, lo, hi = num(stack[-3]), num(stack[-2]), num(stack[-1])
                del stack[-3:]
                stack.append(_bool(lo <= x < hi))
            elif op in (0xA6, 0xA7, 0xA8, 0xA9, 0xAA):                                 # hashes
                need(1)
                fn = {0xA6: ripemd160, 0xA7: sha1, 0xA8: sha256, 0xA9: hash160, 0xAA: hash256}[op]
                stack.append(fn(stack.pop()))
            elif op == 0xAB:
                codesep = end
            elif op in (0xAC, 0xAD):                                                   # CHECKSIG
                need(2)
                sig, pk = stack[-2], stack[-1]
                code = script[codesep:]
                if sigversion == BASE:
                    code, found = find_and_delete(code, push_raw(sig))
                    if found and "CONST_SCRIPTCODE" in flags:
                        raise ScriptError("SIG_FINDANDDELETE")
                _check_sig_encoding(sig, flags)
                _check_pubkey_encoding(pk, flags, sigversion)
                ok = checker.check_sig(sig, pk, code, sigversion, flags)
                if not ok and "NULLFAIL" in flags and sig:
                    raise ScriptError("NULLFAIL")
                del stack[-2:]
                if op == 0xAC:
                    stack.append(_bool(ok))
                elif not ok:
                    raise ScriptError("CHECKSIGVERIFY")
            elif op in (0xAE, 0xAF):                                                   # CHECKMULTISIG
                i = 1
                need(i)
                nkeys = num(stack[-i])
                if nkeys < 0 or nkeys > MAX_PUBKEYS:
                    raise ScriptError("PUBKEY_COUNT")
                nops += nkeys
                if nops > MAX_OPS:
                    raise ScriptError("OP_COUNT")
                i += 1
                ikey, ikey2 = i, nkeys + 2
                i += nkeys
                need(i)
                nsigs = num(stack[-i])
                if nsigs < 0 or nsigs > nkeys:
                    raise ScriptError("SIG_COUNT")
                i += 1
                isig = i
                i += nsigs
                need(i)
                code = script[codesep:]
                if sigversion == BASE:
                    for k in range(nsigs):
                        code, found = find_and_delete(code, push_raw(stack[-isig - k]))
                        if found and "CONST_SCRIPTCODE" in flags:
                            raise ScriptError("SIG_FINDANDDELETE")
                success = True
                while success and nsigs > 0:
                    sig, pk = stack[-isig], stack[-ikey]
                    _check_sig_encoding(sig, flags)
                    _check_pubkey_encoding(pk, flags, sigversion)
                    if checker.check_sig(sig, pk, code, sigversion, flags):
                        isig += 1
                        nsigs -= 1
                    ikey += 1
                    nkeys -= 1
                    if nsigs > nkeys:
                        success = False
                while i > 1:
                    i -= 1
                    if not success and "NULLFAIL" in flags and ikey2 == 0 and stack[-1]:
                        raise ScriptError("NULLFAIL")
                    if ikey2 > 0:
                        ikey2 -= 1
                    stack.pop()
                need(1)
                if "NULLDUMMY" in flags and stack[-1]:
                    raise ScriptError("SIG_NULLDUMMY")
                stack.pop()
                if op == 0xAE:
                    stack.append(_bool(success))
                elif not success:
                    raise ScriptError("CHECKMULTISIGVERIFY")
            else:                      # OP_RESERVED/VER/VERIF/VERNOTIF/RESERVED1/2, 0xba.., unknown
                raise ScriptError("BAD_OPCODE", f"0x{op:02x}")

        if len(stack) + len(alt) > MAX_STACK_SIZE:
            raise ScriptError("STACK_SIZE")
        if trace:
            trace(step, opcode, data, list(stack), list(alt), executing)
        step += 1
    if cond:
        raise ScriptError("UNBALANCED_CONDITIONAL")


# ----------------------------------------------------------------- verification

def witness_program(spk: bytes):
    if not 4 <= len(spk) <= 42 or (spk[0] != 0 and not 0x51 <= spk[0] <= 0x60) or spk[1] + 2 != len(spk):
        return None
    return (0 if spk[0] == 0 else spk[0] - 0x50), spk[2:]


def _verify_witness(version, program, witness, flags, checker):
    if version == 0:
        if len(program) == 32:
            if not witness:
                raise ScriptError("WITNESS_PROGRAM_WITNESS_EMPTY")
            script, stack = witness[-1], list(witness[:-1])
            if sha256(script) != program:
                raise ScriptError("WITNESS_PROGRAM_MISMATCH")
        elif len(program) == 20:
            if len(witness) != 2:
                raise ScriptError("WITNESS_PROGRAM_MISMATCH")
            script = b"\x76\xa9\x14" + program + b"\x88\xac"
            stack = list(witness)
        else:
            raise ScriptError("WITNESS_PROGRAM_WRONG_LENGTH")
        if any(len(x) > MAX_ELEMENT for x in stack):
            raise ScriptError("PUSH_SIZE")
        eval_script(stack, script, flags, checker, WITNESS_V0)
        if len(stack) != 1:
            raise ScriptError("CLEANSTACK")
        if not cast_to_bool(stack[-1]):
            raise ScriptError("EVAL_FALSE")
    elif version == 1 and len(program) == 32:
        raise Unsupported("Taproot (witness v1) is not implemented")
    elif "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM" in flags:
        raise ScriptError("DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM")


def verify_script(script_sig: bytes, spk: bytes, witness, flags, checker: SigChecker) -> None:
    """Port of Core's VerifyScript. Returns None on success, raises ScriptError on failure."""
    flags = frozenset(flags)
    witness = list(witness or [])
    if "SIGPUSHONLY" in flags and not is_push_only(script_sig):
        raise ScriptError("SIG_PUSHONLY")
    stack: List[bytes] = []
    eval_script(stack, script_sig, flags, checker, BASE)
    stack_copy = list(stack) if "P2SH" in flags else None
    eval_script(stack, spk, flags, checker, BASE)
    if not stack or not cast_to_bool(stack[-1]):
        raise ScriptError("EVAL_FALSE")
    had_witness = False
    wp = witness_program(spk) if "WITNESS" in flags else None
    if wp:
        had_witness = True
        if script_sig:
            raise ScriptError("WITNESS_MALLEATED")
        _verify_witness(*wp, witness, flags, checker)
        del stack[1:]
    is_p2sh = len(spk) == 23 and spk[0] == 0xA9 and spk[1] == 0x14 and spk[22] == 0x87
    if "P2SH" in flags and is_p2sh:
        if not is_push_only(script_sig):
            raise ScriptError("SIG_PUSHONLY")
        stack = stack_copy
        if not stack:
            raise ScriptError("EVAL_FALSE")
        redeem = stack.pop()
        eval_script(stack, redeem, flags, checker, BASE)
        if not stack or not cast_to_bool(stack[-1]):
            raise ScriptError("EVAL_FALSE")
        rwp = witness_program(redeem) if "WITNESS" in flags else None
        if rwp:
            had_witness = True
            if script_sig != push_raw(redeem):
                raise ScriptError("WITNESS_MALLEATED_P2SH")
            _verify_witness(*rwp, witness, flags, checker)
            del stack[1:]
    if "CLEANSTACK" in flags and len(stack) != 1:
        raise ScriptError("CLEANSTACK")
    if "WITNESS" in flags and not had_witness and witness:
        raise ScriptError("WITNESS_UNEXPECTED")


def verify_ok(*args, **kw):
    """Returns (ok, error_code_or_None)."""
    try:
        verify_script(*args, **kw)
        return True, None
    except ScriptError as e:
        return False, e.code
