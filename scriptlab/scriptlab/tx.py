"""Transactions: (de)serialization, txid, legacy and BIP143 signature hashes."""
from dataclasses import dataclass, field
from typing import List

from .hashes import hash256
from .script import ScriptError, push_raw, read_op

SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY = 1, 2, 3, 0x80


def ser_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_varint(b: bytes, pos: int):
    first = b[pos]
    if first < 0xFD:
        return first, pos + 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(b[pos + 1:pos + 1 + width], "little"), pos + 1 + width


def ser_str(b: bytes) -> bytes:
    return ser_varint(len(b)) + b


@dataclass
class TxIn:
    prevout_hash: bytes          # 32 bytes, internal (little-endian) order
    prevout_n: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF
    witness: List[bytes] = field(default_factory=list)


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes


@dataclass
class Tx:
    version: int = 2
    vin: List[TxIn] = field(default_factory=list)
    vout: List[TxOut] = field(default_factory=list)
    locktime: int = 0

    def serialize(self, witness: bool = True) -> bytes:
        use_wit = witness and any(i.witness for i in self.vin)
        out = bytearray(self.version.to_bytes(4, "little", signed=True))
        if use_wit:
            out += b"\x00\x01"
        out += ser_varint(len(self.vin))
        for i in self.vin:
            out += i.prevout_hash + i.prevout_n.to_bytes(4, "little") + ser_str(i.script_sig) \
                + i.sequence.to_bytes(4, "little")
        out += ser_varint(len(self.vout))
        for o in self.vout:
            out += o.value.to_bytes(8, "little") + ser_str(o.script_pubkey)
        if use_wit:
            for i in self.vin:
                out += ser_varint(len(i.witness))
                for item in i.witness:
                    out += ser_str(item)
        out += self.locktime.to_bytes(4, "little")
        return bytes(out)

    def txid(self) -> str:
        return hash256(self.serialize(witness=False))[::-1].hex()

    @classmethod
    def parse(cls, raw: bytes) -> "Tx":
        pos = 4
        tx = cls(version=int.from_bytes(raw[:4], "little", signed=True))
        has_wit = raw[pos] == 0 and raw[pos + 1] != 0
        if has_wit:
            if raw[pos + 1] != 1:
                raise ValueError("unknown segwit flag")
            pos += 2
        n_in, pos = read_varint(raw, pos)
        for _ in range(n_in):
            h = raw[pos:pos + 32]
            n = int.from_bytes(raw[pos + 32:pos + 36], "little")
            pos += 36
            ln, pos = read_varint(raw, pos)
            ss = raw[pos:pos + ln]
            pos += ln
            seq = int.from_bytes(raw[pos:pos + 4], "little")
            pos += 4
            tx.vin.append(TxIn(h, n, ss, seq))
        n_out, pos = read_varint(raw, pos)
        for _ in range(n_out):
            v = int.from_bytes(raw[pos:pos + 8], "little")
            pos += 8
            ln, pos = read_varint(raw, pos)
            tx.vout.append(TxOut(v, raw[pos:pos + ln]))
            pos += ln
        if has_wit:
            for i in tx.vin:
                cnt, pos = read_varint(raw, pos)
                for _ in range(cnt):
                    ln, pos = read_varint(raw, pos)
                    i.witness.append(raw[pos:pos + ln])
                    pos += ln
        tx.locktime = int.from_bytes(raw[pos:pos + 4], "little")
        pos += 4
        if pos != len(raw):
            raise ValueError("trailing bytes after transaction")
        return tx


def _strip_codeseparators(script: bytes) -> bytes:
    out, pos = bytearray(), 0
    while pos < len(script):
        r = read_op(script, pos)
        if r is None:
            out += script[pos:]
            break
        if r[0] != 0xAB:
            out += script[pos:r[2]]
        pos = r[2]
    return bytes(out)


def legacy_sighash(tx: Tx, idx: int, script_code: bytes, hash_type: int) -> bytes:
    base = hash_type & 0x1F
    if base == SIGHASH_SINGLE and idx >= len(tx.vout):
        return (1).to_bytes(32, "little")          # the famous SIGHASH_SINGLE bug
    acp = bool(hash_type & SIGHASH_ANYONECANPAY)
    code = _strip_codeseparators(script_code)
    out = bytearray(tx.version.to_bytes(4, "little", signed=True))
    ins = [idx] if acp else range(len(tx.vin))
    out += ser_varint(len(ins) if acp else len(tx.vin))
    for n in ins:
        i = tx.vin[n]
        out += i.prevout_hash + i.prevout_n.to_bytes(4, "little")
        out += ser_str(code if n == idx else b"")
        seq = i.sequence if (n == idx or base not in (SIGHASH_NONE, SIGHASH_SINGLE)) else 0
        out += seq.to_bytes(4, "little")
    if base == SIGHASH_NONE:
        out += ser_varint(0)
    elif base == SIGHASH_SINGLE:
        out += ser_varint(idx + 1)
        for n in range(idx):
            out += (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + ser_str(b"")
        o = tx.vout[idx]
        out += o.value.to_bytes(8, "little") + ser_str(o.script_pubkey)
    else:
        out += ser_varint(len(tx.vout))
        for o in tx.vout:
            out += o.value.to_bytes(8, "little") + ser_str(o.script_pubkey)
    out += tx.locktime.to_bytes(4, "little") + hash_type.to_bytes(4, "little")
    return hash256(bytes(out))


def bip143_sighash(tx: Tx, idx: int, script_code: bytes, amount: int, hash_type: int) -> bytes:
    base = hash_type & 0x1F
    acp = bool(hash_type & SIGHASH_ANYONECANPAY)
    zero = b"\x00" * 32
    h_prev = zero if acp else hash256(b"".join(i.prevout_hash + i.prevout_n.to_bytes(4, "little") for i in tx.vin))
    h_seq = zero if (acp or base in (SIGHASH_NONE, SIGHASH_SINGLE)) else \
        hash256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    if base not in (SIGHASH_NONE, SIGHASH_SINGLE):
        h_out = hash256(b"".join(o.value.to_bytes(8, "little") + ser_str(o.script_pubkey) for o in tx.vout))
    elif base == SIGHASH_SINGLE and idx < len(tx.vout):
        o = tx.vout[idx]
        h_out = hash256(o.value.to_bytes(8, "little") + ser_str(o.script_pubkey))
    else:
        h_out = zero
    i = tx.vin[idx]
    pre = (tx.version.to_bytes(4, "little", signed=True) + h_prev + h_seq
           + i.prevout_hash + i.prevout_n.to_bytes(4, "little") + ser_str(script_code)
           + amount.to_bytes(8, "little") + i.sequence.to_bytes(4, "little") + h_out
           + tx.locktime.to_bytes(4, "little") + hash_type.to_bytes(4, "little"))
    return hash256(pre)
