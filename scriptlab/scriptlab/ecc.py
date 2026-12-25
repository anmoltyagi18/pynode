"""secp256k1 and ECDSA, from scratch (affine arithmetic; clarity over speed).

`sign` exists only so tests can build valid signatures. It is NOT production signing code.
"""
import hashlib
import hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
HALF_N = N // 2

Point = tuple  # (x, y) or None for infinity


def _inv(x: int, m: int) -> int:
    return pow(x, -1, m)


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def point_mul(k: int, pt=G):
    k %= N
    result = None
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def on_curve(pt) -> bool:
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - 7) % P == 0


def _lift_x(x: int, odd: int):
    if not 0 <= x < P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if (y & 1) == odd else P - y)


def pubkey_parse(b: bytes):
    """Accepts compressed (02/03), uncompressed (04) and hybrid (06/07) like libsecp256k1."""
    if len(b) == 33 and b[0] in (2, 3):
        return _lift_x(int.from_bytes(b[1:], "big"), b[0] & 1)
    if len(b) == 65 and b[0] in (4, 6, 7):
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:], "big")
        if not (x < P and y < P) or not on_curve((x, y)):
            return None
        if b[0] in (6, 7) and (y & 1) != (b[0] & 1):
            return None
        return (x, y)
    return None


def pubkey_serialize(pt, compressed=True) -> bytes:
    x, y = pt
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def ecdsa_verify(pt, msg32: bytes, r: int, s: int, normalize_s=True) -> bool:
    """Like Bitcoin Core's CPubKey::Verify, high-S is normalized (accepted) unless the caller
    enforces LOW_S separately."""
    if pt is None or not (1 <= r < N and 1 <= s < N):
        return False
    if normalize_s and s > HALF_N:
        s = N - s
    z = int.from_bytes(msg32, "big")
    w = _inv(s, N)
    q = point_add(point_mul(z * w % N, G), point_mul(r * w % N, pt))
    return q is not None and q[0] % N == r


def der_encode(r: int, s: int) -> bytes:
    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        return (b"\x00" + b) if b[0] & 0x80 else b
    rb, sb = enc(r), enc(s)
    body = b"\x02" + bytes([len(rb)]) + rb + b"\x02" + bytes([len(sb)]) + sb
    return b"\x30" + bytes([len(body)]) + body


def sign(priv: int, msg32: bytes):
    """Test helper: deterministic nonce via HMAC (not byte-identical to RFC6979). Returns low-S (r, s)."""
    z = int.from_bytes(msg32, "big")
    ctr = 0
    while True:
        k = int.from_bytes(hmac.new(priv.to_bytes(32, "big"), msg32 + bytes([ctr]), hashlib.sha256).digest(), "big") % N
        ctr += 1
        if k == 0:
            continue
        r = point_mul(k)[0] % N
        if r == 0:
            continue
        s = _inv(k, N) * (z + r * priv) % N
        if s == 0:
            continue
        return r, (N - s if s > HALF_N else s)
