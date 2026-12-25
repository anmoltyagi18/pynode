import unittest

from scriptlab import ecc
from scriptlab.hashes import _ripemd160_py, hash160, sha256
from scriptlab.script import (assemble, disassemble, find_and_delete, num_decode, num_encode,
                              push_raw, ScriptError)
from scriptlab.tx import Tx, TxIn, TxOut, legacy_sighash


class TestHashes(unittest.TestCase):
    def test_ripemd160_vectors(self):
        self.assertEqual(_ripemd160_py(b"").hex(), "9c1185a5c5e9fc54612808977ee8f548b2258d31")
        self.assertEqual(_ripemd160_py(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")

    def test_hash160_empty(self):
        self.assertEqual(hash160(b"").hex(), "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb")


class TestEcc(unittest.TestCase):
    def test_known_point(self):
        self.assertEqual(ecc.point_mul(2)[0], 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5)
        self.assertIsNone(ecc.point_mul(ecc.N))

    def test_sign_verify(self):
        priv, msg = 0xC0FFEE, sha256(b"hello")
        pub = ecc.point_mul(priv)
        r, s = ecc.sign(priv, msg)
        self.assertTrue(ecc.ecdsa_verify(pub, msg, r, s))
        self.assertTrue(ecc.ecdsa_verify(pub, msg, r, ecc.N - s))     # high-S accepted like Core
        self.assertFalse(ecc.ecdsa_verify(pub, sha256(b"other"), r, s))

    def test_pubkey_roundtrip(self):
        pub = ecc.point_mul(12345)
        self.assertEqual(ecc.pubkey_parse(ecc.pubkey_serialize(pub, True)), pub)
        self.assertEqual(ecc.pubkey_parse(ecc.pubkey_serialize(pub, False)), pub)
        self.assertIsNone(ecc.pubkey_parse(b"\x02" + b"\x00" * 31 + b"\x05"))   # x=5 is not on the curve


class TestScriptUtils(unittest.TestCase):
    def test_scriptnum_roundtrip(self):
        for n in [0, 1, -1, 127, 128, -128, 255, 256, 32767, -32768, 2**31 - 1, -(2**31 - 1)]:
            self.assertEqual(num_decode(num_encode(n)), n, n)
        self.assertEqual(num_encode(128), b"\x80\x00")
        self.assertEqual(num_encode(-1), b"\x81")

    def test_scriptnum_limits(self):
        with self.assertRaises(ScriptError):
            num_decode(b"\x01\x02\x03\x04\x05")
        with self.assertRaises(ScriptError):
            num_decode(b"\x00\x00", minimal=True)
        self.assertEqual(num_decode(b"\x00\x00"), 0)

    def test_assemble_disassemble(self):
        self.assertEqual(assemble("1 2 ADD"), bytes([0x51, 0x52, 0x93]))
        self.assertEqual(assemble("-1 0 16"), bytes([0x4F, 0x00, 0x60]))
        self.assertEqual(assemble("0xdeadbeef"), bytes.fromhex("04deadbeef"))
        self.assertEqual(assemble("1000"), bytes.fromhex("02e803"))
        self.assertEqual(disassemble(assemble("DUP HASH160 0x" + "ab" * 20 + " EQUALVERIFY CHECKSIG")),
                         "OP_DUP OP_HASH160 0x" + "ab" * 20 + " OP_EQUALVERIFY OP_CHECKSIG")

    def test_find_and_delete(self):
        target = push_raw(b"\xaa\xbb")
        s = b"\x51" + target + b"\x52" + target + target
        self.assertEqual(find_and_delete(s, target), (b"\x51\x52", 3))
        self.assertEqual(find_and_delete(b"\x51\x52", target), (b"\x51\x52", 0))


class TestTx(unittest.TestCase):
    def make(self):
        return Tx(2, [TxIn(b"\x07" * 32, 3, b"\x51", 0xFFFFFFFE, [b"\x01", b"\x02\x03"]),
                      TxIn(b"\x08" * 32, 0, b"", 5, [])],
                  [TxOut(1000, b"\x00\x14" + b"\x22" * 20), TxOut(5, b"\x6a")], 77)

    def test_roundtrip(self):
        tx = self.make()
        self.assertEqual(Tx.parse(tx.serialize()), tx)
        self.assertEqual(Tx.parse(tx.serialize(witness=False)).vin[0].witness, [])

    def test_txid_ignores_witness(self):
        a, b = self.make(), self.make()
        b.vin[0].witness = [b"\xff"]
        self.assertEqual(a.txid(), b.txid())

    def test_sighash_single_bug(self):
        tx = self.make()
        tx.vout = tx.vout[:1]
        self.assertEqual(legacy_sighash(tx, 1, b"\x51", 3), (1).to_bytes(32, "little"))


if __name__ == "__main__":
    unittest.main()
