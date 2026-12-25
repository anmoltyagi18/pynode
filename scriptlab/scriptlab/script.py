"""Script parsing, number encoding, assembler and disassembler."""
import re

from .opcodes import OPCODES, NAMES, opname


class ScriptError(Exception):
    """A script failed. `code` loosely follows Bitcoin Core's ScriptError names."""

    def __init__(self, code: str, msg: str = ""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


class Unsupported(Exception):
    """Feature deliberately not implemented (e.g. Taproot)."""


def read_op(script: bytes, pos: int):
    """Parse one op at pos. Returns (opcode, data_or_None, next_pos) or None if truncated."""
    n = len(script)
    opcode = script[pos]
    pos += 1
    if opcode > 0x4E:
        return opcode, None, pos
    if opcode < 0x4C:
        size = opcode
    else:
        width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
        if pos + width > n:
            return None
        size = int.from_bytes(script[pos:pos + width], "little")
        pos += width
    if pos + size > n:
        return None
    return opcode, bytes(script[pos:pos + size]), pos + size


def iter_ops(script: bytes):
    """Yield (opcode, data, end_pos). Raises BAD_OPCODE when it reaches a truncated push."""
    pos = 0
    while pos < len(script):
        r = read_op(script, pos)
        if r is None:
            raise ScriptError("BAD_OPCODE", "truncated push")
        yield r
        pos = r[2]


def is_push_only(script: bytes) -> bool:
    try:
        return all(op <= 0x60 for op, _, _ in iter_ops(script))
    except ScriptError:
        return False


def cast_to_bool(v: bytes) -> bool:
    for i, b in enumerate(v):
        if b != 0:
            return not (i == len(v) - 1 and b == 0x80)
    return False


def num_decode(v: bytes, max_size: int = 4, minimal: bool = False) -> int:
    if len(v) > max_size:
        raise ScriptError("UNKNOWN_ERROR", "script number overflow")
    if minimal and v and (v[-1] & 0x7F) == 0:
        if len(v) == 1 or not (v[-2] & 0x80):
            raise ScriptError("UNKNOWN_ERROR", "non-minimally encoded script number")
    if not v:
        return 0
    n = int.from_bytes(v, "little")
    if v[-1] & 0x80:
        n &= ~(0x80 << (8 * (len(v) - 1)))
        return -n
    return n


def num_encode(n: int) -> bytes:
    if n == 0:
        return b""
    neg = n < 0
    a = abs(n)
    out = bytearray()
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def push_raw(data: bytes) -> bytes:
    """Length-prefixed push exactly like Core's `CScript << vector` (no OP_N shortcuts)."""
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + n.to_bytes(2, "little") + data
    return b"\x4e" + n.to_bytes(4, "little") + data


def push_minimal(data: bytes) -> bytes:
    if len(data) == 0:
        return b"\x00"
    if len(data) == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    if len(data) == 1 and data[0] == 0x81:
        return b"\x4f"
    return push_raw(data)


def check_minimal_push(data: bytes, opcode: int) -> bool:
    n = len(data)
    if n == 0:
        return opcode == 0x00
    if n == 1 and 1 <= data[0] <= 16:
        return opcode == 0x50 + data[0]
    if n == 1 and data[0] == 0x81:
        return opcode == 0x4F
    if n <= 75:
        return opcode == n
    if n <= 255:
        return opcode == 0x4C
    if n <= 65535:
        return opcode == 0x4D
    return True


def find_and_delete(script: bytes, target: bytes):
    """Port of CScript::FindAndDelete. Returns (new_script, count)."""
    if not target:
        return script, 0
    n = len(target)
    pc = pc2 = count = 0
    res = bytearray()
    while True:
        res += script[pc2:pc]
        while len(script) - pc >= n and script[pc:pc + n] == target:
            pc += n
            count += 1
        pc2 = pc
        if pc >= len(script):
            break
        r = read_op(script, pc)
        if r is None:
            break
        pc = r[2]
    if count == 0:
        return script, 0
    res += script[pc2:]
    return bytes(res), count


# ---------------------------------------------------------------- assembler

def assemble(asm: str) -> bytes:
    """Tokens: OP_X or X names, decimal ints, 0xHEX (minimal push), raw:HEX (verbatim bytes), 'text'."""
    out = bytearray()
    for tok in asm.split():
        up = tok.upper()
        if tok.startswith("raw:"):
            out += bytes.fromhex(tok[4:])
        elif tok.startswith("0x"):
            out += push_minimal(bytes.fromhex(tok[2:]))
        elif len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
            out += push_minimal(tok[1:-1].encode())
        elif up in OPCODES:
            out.append(OPCODES[up])
        elif ("OP_" + up) in OPCODES:
            out.append(OPCODES["OP_" + up])
        else:
            try:
                n = int(tok)
            except ValueError:
                raise ValueError(f"unknown token: {tok!r}")
            if n == 0:
                out.append(0x00)
            elif n == -1:
                out.append(0x4F)
            elif 1 <= n <= 16:
                out.append(0x50 + n)
            else:
                out += push_raw(num_encode(n))
    return bytes(out)


def disassemble(script: bytes) -> str:
    parts, pos = [], 0
    while pos < len(script):
        r = read_op(script, pos)
        if r is None:
            parts.append(f"[truncated:{script[pos:].hex()}]")
            break
        opcode, data, pos = r
        if data is None:
            parts.append(opname(opcode))
        elif opcode == 0 and not data:
            parts.append("OP_0")
        else:
            parts.append("0x" + data.hex() if data else "0x")
    return " ".join(parts)


def assemble_core(asm: str) -> bytes:
    """Assembler with the exact semantics of Bitcoin Core's test-vector parser (ParseScript):
    decimal ints -> OP_N or minimal number push; 0xHEX -> raw bytes inserted as-is (NOT a push);
    'text' -> data push; NAME or OP_NAME -> opcode."""
    out = bytearray()
    for w in asm.split():
        if re.fullmatch(r"-?[0-9]+", w):
            n = int(w)
            if n == 0:
                out.append(0x00)
            elif n == -1:
                out.append(0x4F)
            elif 1 <= n <= 16:
                out.append(0x50 + n)
            else:
                out += push_raw(num_encode(n))
        elif w.startswith("0x") and len(w) > 2 and len(w) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", w[2:]):
            out += bytes.fromhex(w[2:])
        elif len(w) >= 2 and w[0] == "'" and w[-1] == "'":
            out += push_raw(w[1:-1].encode())
        elif ("OP_" + w) in OPCODES and not w.startswith("OP_"):
            out.append(OPCODES["OP_" + w])
        elif w in OPCODES:
            out.append(OPCODES[w])
        else:
            raise ValueError(f"unknown token: {w!r}")
    return bytes(out)
