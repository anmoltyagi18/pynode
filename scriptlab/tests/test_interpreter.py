import unittest

from scriptlab.hashes import hash160, sha256
from scriptlab import ecc
from scriptlab.interpreter import (BASE, CONSENSUS_FLAGS, STANDARD_FLAGS, WITNESS_V0, SigChecker,
                                   TxChecker, eval_script, verify_ok, verify_script)
from scriptlab.script import ScriptError, Unsupported, assemble, cast_to_bool, push_raw
from scriptlab.tx import Tx, TxIn, TxOut, bip143_sighash, legacy_sighash

NONE = frozenset()


def run(asm_or_bytes, stack=None, flags=NONE, sigversion=BASE, checker=None):
    """Returns 'OK' if the script runs and leaves a true top, else the error code."""
    script = asm_or_bytes if isinstance(asm_or_bytes, bytes) else assemble(asm_or_bytes)
    st = list(stack or [])
    try:
        eval_script(st, script, flags, checker or SigChecker(), sigversion)
    except ScriptError as e:
        return e.code
    return "OK" if st and cast_to_bool(st[-1]) else "EVAL_FALSE"


class TestEval(unittest.TestCase):
    VECTORS = [
        ("1", "OK"), ("0", "EVAL_FALSE"), ("", "EVAL_FALSE"),
        ("1 2 ADD 3 EQUAL", "OK"),
        ("5 NEGATE ABS 5 EQUAL", "OK"),
        ("3 4 MIN 3 EQUAL", "OK"), ("3 4 MAX 4 EQUAL", "OK"), ("5 3 8 WITHIN", "OK"), ("8 3 8 WITHIN", "EVAL_FALSE"),
        ("1 0 BOOLOR", "OK"), ("1 0 BOOLAND", "EVAL_FALSE"),
        ("2 3 MUL", "DISABLED_OPCODE"), ("0 IF CAT ENDIF 1", "DISABLED_OPCODE"),
        ("1 IF 2 ELSE 3 ENDIF 2 EQUAL", "OK"), ("0 IF 2 ELSE 3 ENDIF 3 EQUAL", "OK"),
        ("0 NOTIF 1 ENDIF", "OK"),
        ("0 IF VERIF ENDIF 1", "BAD_OPCODE"), ("0 IF RESERVED ENDIF 1", "OK"), ("RESERVED 1", "BAD_OPCODE"),
        ("1 VER", "BAD_OPCODE"), ("raw:51ba", "BAD_OPCODE"), ("raw:51ff", "BAD_OPCODE"),
        ("1 RETURN", "OP_RETURN"),
        ("IF 1 ENDIF", "UNBALANCED_CONDITIONAL"), ("1 IF 1", "UNBALANCED_CONDITIONAL"),
        ("ENDIF", "UNBALANCED_CONDITIONAL"), ("ELSE", "UNBALANCED_CONDITIONAL"),
        ("DUP", "INVALID_STACK_OPERATION"), ("1 2 3 3 PICK 1 EQUAL", "INVALID_STACK_OPERATION"),
        ("FROMALTSTACK", "INVALID_ALTSTACK_OPERATION"),
        ("1 2 3 ROT 1 EQUALVERIFY 3 EQUALVERIFY 2 EQUAL", "OK"),
        ("1 2 SWAP 1 EQUALVERIFY 2 EQUAL", "OK"),
        ("1 2 3 2 PICK 1 EQUAL", "OK"),
        ("1 2 3 2 ROLL 1 EQUALVERIFY 3 EQUALVERIFY 2 EQUAL", "OK"),
        ("1 2 TUCK DEPTH 3 EQUALVERIFY 2 EQUALVERIFY 1 EQUALVERIFY 2 EQUAL", "OK"),
        ("1 2 3 4 2SWAP 2 EQUALVERIFY 1 EQUALVERIFY 4 EQUALVERIFY 3 EQUAL", "OK"),
        ("1 2 3 4 5 6 2ROT 2 EQUALVERIFY 1 EQUALVERIFY 6 EQUALVERIFY 5 EQUALVERIFY 4 EQUALVERIFY 3 EQUAL", "OK"),
        ("7 TOALTSTACK 1 FROMALTSTACK 7 EQUALVERIFY", "OK"),
        ("0xabcd SIZE 2 EQUALVERIFY", "OK"),
        ("0 SHA256 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 EQUAL", "OK"),
        ("0 SHA1 0xda39a3ee5e6b4b0d3255bfef95601890afd80709 EQUAL", "OK"),
        ("0 RIPEMD160 0x9c1185a5c5e9fc54612808977ee8f548b2258d31 EQUAL", "OK"),
        ("0 HASH160 0xb472a266d0bd89c13706a4132ccfb16f7c3b9fcb EQUAL", "OK"),
        ("0x0000 NOT", "OK"),                                 # non-minimal number is fine without MINIMALDATA
        ("0x0102030405 1 ADD", "UNKNOWN_ERROR"),              # 5-byte operand overflows 4-byte math
        ("0x80 NOT", "OK"),                                   # negative zero is zero
        ("1 NOP1 NOP4", "OK"),
        ("1 RETURN", "OP_RETURN"),
        ("raw:4c", "BAD_OPCODE"), ("raw:4d01", "BAD_OPCODE"), ("raw:05aabb", "BAD_OPCODE"),
        ("1 2 NUMEQUALVERIFY 1", "NUMEQUALVERIFY"), ("2 2 NUMEQUALVERIFY 1", "OK"),
        ("1 EQUALVERIFY", "INVALID_STACK_OPERATION"), ("1 2 EQUALVERIFY 1", "EQUALVERIFY"),
        ("0 VERIFY 1", "VERIFY"),
    ]

    def test_vectors(self):
        for asm, want in self.VECTORS:
            with self.subTest(asm=asm):
                self.assertEqual(run(asm), want)

    def test_minimaldata_flags(self):
        mf = frozenset({"MINIMALDATA"})
        self.assertEqual(run("raw:0101", flags=NONE), "OK")
        self.assertEqual(run("raw:0101", flags=mf), "MINIMALDATA")        # should have been OP_1
        self.assertEqual(run("raw:4c0100 DROP 1", flags=mf), "MINIMALDATA")
        self.assertEqual(run("0x0000 NOT", flags=mf), "UNKNOWN_ERROR")    # non-minimal number
        self.assertEqual(run("0x7f", flags=mf), "OK")

    def test_nops_discouraged(self):
        f = frozenset({"DISCOURAGE_UPGRADABLE_NOPS"})
        self.assertEqual(run("1 NOP1", flags=f), "DISCOURAGE_UPGRADABLE_NOPS")
        self.assertEqual(run("1 NOP", flags=f), "OK")
        self.assertEqual(run("1 CHECKLOCKTIMEVERIFY", flags=f), "DISCOURAGE_UPGRADABLE_NOPS")

    def test_minimalif_only_in_witness_v0(self):
        f = frozenset({"MINIMALIF"})
        prog = "IF 1 ELSE 0 ENDIF"
        self.assertEqual(run(prog, [b"\x02"], f, WITNESS_V0), "MINIMALIF")
        self.assertEqual(run(prog, [b"\x01"], f, WITNESS_V0), "OK")
        self.assertEqual(run(prog, [b""], f, WITNESS_V0), "EVAL_FALSE")
        self.assertEqual(run(prog, [b"\x02"], f, BASE), "OK")

    def test_limits(self):
        self.assertEqual(run("1 " * 1000), "OK")
        self.assertEqual(run("1 " * 1001), "STACK_SIZE")
        self.assertEqual(run("1 " + "NOP " * 201), "OK")
        self.assertEqual(run("1 " + "NOP " * 202), "OP_COUNT")
        self.assertEqual(run(push_raw(b"\x01" * 520)), "OK")
        self.assertEqual(run(push_raw(b"\x01" * 521)), "PUSH_SIZE")
        self.assertEqual(run(b"\x61" * 10001), "SCRIPT_SIZE")

    def test_stack_limit_counts_altstack(self):
        base = [b"\x01"] * 600
        self.assertEqual(run("TOALTSTACK " * 100 + "1 " * 400, stack=base), "OK")           # 500 + 100 + 400 = 1000
        self.assertEqual(run("TOALTSTACK " * 100 + "1 " * 401, stack=base), "STACK_SIZE")  # 1001


def make_tx(version=2, locktime=0, sequence=0xFFFFFFFE):
    return Tx(version, [TxIn(b"\x42" * 32, 1, b"", sequence, [])], [TxOut(5000, b"\x6a")], locktime)


class TestLocktime(unittest.TestCase):
    F = frozenset({"CHECKLOCKTIMEVERIFY", "CHECKSEQUENCEVERIFY"})

    def run_tx(self, asm, tx):
        return run(asm, flags=self.F, checker=TxChecker(tx, 0, 0))

    def test_cltv(self):
        tx = make_tx(locktime=100, sequence=0)
        self.assertEqual(self.run_tx("99 CHECKLOCKTIMEVERIFY DROP 1", tx), "OK")
        self.assertEqual(self.run_tx("100 CHECKLOCKTIMEVERIFY DROP 1", tx), "OK")
        self.assertEqual(self.run_tx("101 CHECKLOCKTIMEVERIFY DROP 1", tx), "UNSATISFIED_LOCKTIME")
        self.assertEqual(self.run_tx("500000000 CHECKLOCKTIMEVERIFY DROP 1", tx), "UNSATISFIED_LOCKTIME")
        self.assertEqual(self.run_tx("-1 CHECKLOCKTIMEVERIFY DROP 1", tx), "NEGATIVE_LOCKTIME")
        self.assertEqual(self.run_tx("CHECKLOCKTIMEVERIFY", tx), "INVALID_STACK_OPERATION")
        self.assertEqual(self.run_tx("99 CHECKLOCKTIMEVERIFY DROP 1", make_tx(locktime=100, sequence=0xFFFFFFFF)),
                         "UNSATISFIED_LOCKTIME")

    def test_csv(self):
        tx = make_tx(version=2, sequence=10)
        self.assertEqual(self.run_tx("10 CHECKSEQUENCEVERIFY DROP 1", tx), "OK")
        self.assertEqual(self.run_tx("11 CHECKSEQUENCEVERIFY DROP 1", tx), "UNSATISFIED_LOCKTIME")
        self.assertEqual(self.run_tx("10 CHECKSEQUENCEVERIFY DROP 1", make_tx(version=1, sequence=10)),
                         "UNSATISFIED_LOCKTIME")
        # disable-flag bit set in the operand => behaves as a NOP
        self.assertEqual(self.run_tx("0x0000008000 CHECKSEQUENCEVERIFY DROP 1", make_tx(sequence=0xFFFFFFFE)), "OK")
        # time-based operand against block-based sequence => fail
        self.assertEqual(self.run_tx("0x400001 CHECKSEQUENCEVERIFY DROP 1".replace("0x400001", "4194305"), tx),
                         "UNSATISFIED_LOCKTIME")

    def test_flags_off_are_nops(self):
        self.assertEqual(run("1 CHECKLOCKTIMEVERIFY"), "OK")


KEY1, KEY2, KEY3 = 0x1111, 0x2222, 0x3333


def pub(k, compressed=True):
    return ecc.pubkey_serialize(ecc.point_mul(k), compressed)


def der_sig(priv, digest, hash_type=1):
    r, s = ecc.sign(priv, digest)
    return ecc.der_encode(r, s) + bytes([hash_type])


class TestSignatures(unittest.TestCase):
    def test_p2pkh(self):
        tx = make_tx()
        pk = pub(KEY1)
        spk = b"\x76\xa9\x14" + hash160(pk) + b"\x88\xac"
        sig = der_sig(KEY1, legacy_sighash(tx, 0, spk, 1))
        ss = push_raw(sig) + push_raw(pk)
        chk = TxChecker(tx, 0, 0)
        self.assertEqual(verify_ok(ss, spk, [], STANDARD_FLAGS, chk), (True, None))
        bad = der_sig(KEY2, legacy_sighash(tx, 0, spk, 1))
        self.assertFalse(verify_ok(push_raw(bad) + push_raw(pk), spk, [], STANDARD_FLAGS, chk)[0])
        tx.vout[0].value += 1                                  # tampering invalidates the signature
        self.assertFalse(verify_ok(ss, spk, [], STANDARD_FLAGS, TxChecker(tx, 0, 0))[0])

    def test_p2wpkh_and_amount_commitment(self):
        tx = make_tx()
        pk = pub(KEY1)
        program = hash160(pk)
        spk = b"\x00\x14" + program
        code = b"\x76\xa9\x14" + program + b"\x88\xac"
        sig = der_sig(KEY1, bip143_sighash(tx, 0, code, 7000, 1))
        tx.vin[0].witness = [sig, pk]
        self.assertEqual(verify_ok(b"", spk, tx.vin[0].witness, STANDARD_FLAGS, TxChecker(tx, 0, 7000)), (True, None))
        self.assertFalse(verify_ok(b"", spk, tx.vin[0].witness, STANDARD_FLAGS, TxChecker(tx, 0, 7001))[0])
        uncompressed = pub(KEY1, False)                        # WITNESS_PUBKEYTYPE: must be compressed
        spk2 = b"\x00\x14" + hash160(uncompressed)
        code2 = b"\x76\xa9\x14" + hash160(uncompressed) + b"\x88\xac"
        sig2 = der_sig(KEY1, bip143_sighash(tx, 0, code2, 7000, 1))
        ok, err = verify_ok(b"", spk2, [sig2, uncompressed], STANDARD_FLAGS, TxChecker(tx, 0, 7000))
        self.assertEqual((ok, err), (False, "WITNESS_PUBKEYTYPE"))
        self.assertTrue(verify_ok(b"", spk2, [sig2, uncompressed], CONSENSUS_FLAGS, TxChecker(tx, 0, 7000))[0])

    def test_high_s_policy_vs_consensus(self):
        tx = make_tx()
        pk = pub(KEY1)
        spk = b"\x76\xa9\x14" + hash160(pk) + b"\x88\xac"
        r, s = ecc.sign(KEY1, legacy_sighash(tx, 0, spk, 1))
        sig = ecc.der_encode(r, ecc.N - s) + b"\x01"            # valid but high-S
        ss = push_raw(sig) + push_raw(pk)
        chk = TxChecker(tx, 0, 0)
        self.assertEqual(verify_ok(ss, spk, [], STANDARD_FLAGS, chk), (False, "SIG_HIGH_S"))
        self.assertEqual(verify_ok(ss, spk, [], CONSENSUS_FLAGS, chk), (True, None))

    def test_bare_multisig_2of3(self):
        tx = make_tx()
        keys = [pub(KEY1), pub(KEY2), pub(KEY3)]
        spk = b"\x52" + b"".join(push_raw(k) for k in keys) + b"\x53\xae"
        dig = legacy_sighash(tx, 0, spk, 1)
        s1, s3 = der_sig(KEY1, dig), der_sig(KEY3, dig)
        chk = TxChecker(tx, 0, 0)
        good = b"\x00" + push_raw(s1) + push_raw(s3)
        self.assertEqual(verify_ok(good, spk, [], STANDARD_FLAGS, chk), (True, None))
        wrong_order = b"\x00" + push_raw(s3) + push_raw(s1)
        self.assertFalse(verify_ok(wrong_order, spk, [], STANDARD_FLAGS, chk)[0])
        self.assertEqual(verify_ok(b"\x51" + push_raw(s1) + push_raw(s3), spk, [], STANDARD_FLAGS, chk),
                         (False, "SIG_NULLDUMMY"))

    def test_nullfail(self):
        tx = make_tx()
        pk = pub(KEY1)
        junk = der_sig(KEY2, b"\x00" * 32)
        self.assertEqual(run(push_raw(junk) + push_raw(pk) + b"\xac", flags=frozenset({"NULLFAIL"}),
                             checker=TxChecker(tx, 0, 0)), "NULLFAIL")
        self.assertEqual(run(b"\x00" + push_raw(pk) + b"\xac NOT".replace(b" NOT", b"\x91"),
                             flags=frozenset({"NULLFAIL"}), checker=TxChecker(tx, 0, 0)), "OK")


class TestProgramTypes(unittest.TestCase):
    F = STANDARD_FLAGS

    def test_p2sh(self):
        redeem = assemble("1 1 ADD 2 EQUAL")
        spk = b"\xa9\x14" + hash160(redeem) + b"\x87"
        self.assertEqual(verify_ok(push_raw(redeem), spk, [], self.F, SigChecker()), (True, None))
        self.assertEqual(verify_ok(push_raw(redeem), spk, [], NONE, SigChecker()), (True, None))
        wrong = assemble("1 1 ADD 3 EQUAL")
        self.assertFalse(verify_ok(push_raw(wrong), spk, [], self.F, SigChecker())[0])
        self.assertEqual(verify_ok(b"\x51\x75" + push_raw(redeem), spk, [], self.F, SigChecker()),
                         (False, "SIG_PUSHONLY"))

    def test_p2wsh(self):
        ws = assemble("DUP 2 EQUALVERIFY 3 ADD 5 EQUAL")
        spk = b"\x00\x20" + sha256(ws)
        self.assertEqual(verify_ok(b"", spk, [b"\x02", ws], self.F, SigChecker()), (True, None))
        self.assertEqual(verify_ok(b"", spk, [b"\x02", assemble("1")], self.F, SigChecker()),
                         (False, "WITNESS_PROGRAM_MISMATCH"))
        self.assertEqual(verify_ok(b"", spk, [], self.F, SigChecker()), (False, "WITNESS_PROGRAM_WITNESS_EMPTY"))
        self.assertEqual(verify_ok(b"\x51", spk, [b"\x02", ws], self.F, SigChecker()), (False, "WITNESS_MALLEATED"))
        ws2 = assemble("1 1")                                    # leaves two items => CLEANSTACK
        self.assertEqual(verify_ok(b"", b"\x00\x20" + sha256(ws2), [ws2], self.F, SigChecker()), (False, "CLEANSTACK"))

    def test_witness_unexpected_and_future_versions(self):
        spk = assemble("1")
        self.assertEqual(verify_ok(b"", spk, [b"\x01"], self.F, SigChecker()), (False, "WITNESS_UNEXPECTED"))
        future = b"\x52\x20" + b"\x07" * 32                      # witness v2 program: anyone-can-spend
        self.assertEqual(verify_ok(b"", future, [], CONSENSUS_FLAGS, SigChecker()), (True, None))
        self.assertEqual(verify_ok(b"", future, [], self.F, SigChecker()),
                         (False, "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"))

    def test_taproot_is_explicitly_unsupported(self):
        with self.assertRaises(Unsupported):
            verify_script(b"", b"\x51\x20" + b"\x07" * 32, [b"\x01" * 64], self.F, SigChecker())

    def test_p2sh_wrapped_p2wsh(self):
        ws = assemble("1")
        redeem = b"\x00\x20" + sha256(ws)
        spk = b"\xa9\x14" + hash160(redeem) + b"\x87"
        self.assertEqual(verify_ok(push_raw(redeem), spk, [ws], self.F, SigChecker()), (True, None))


class TestHarness(unittest.TestCase):
    def test_dry_run_plumbing(self):
        from scriptlab import difftest
        from scriptlab.backends import SelfBackend
        flags = difftest.flag_set("standard")
        stats, mism = difftest.run(SelfBackend(flags), 300, 11, "standard", batch=60, log=lambda *_: None)
        self.assertEqual(mism, [])
        self.assertGreater(stats["both_accept"], 50)
        self.assertGreater(stats["both_reject"], 20)

    def test_generator_is_deterministic(self):
        import random
        from scriptlab.generator import gen_case
        a = [gen_case(random.Random(5)) for _ in range(3)]
        b = [gen_case(random.Random(5)) for _ in range(3)]
        self.assertEqual(a, b)

    def test_interpreter_never_crashes_on_garbage(self):
        import random
        rng = random.Random(99)
        for _ in range(4000):
            script = bytes(rng.randrange(256) for _ in range(rng.randint(0, 30)))
            stack = [bytes(rng.randrange(256) for _ in range(rng.randint(0, 6))) for _ in range(rng.randint(0, 4))]
            for sv in (BASE, WITNESS_V0):
                try:
                    eval_script(list(stack), script, STANDARD_FLAGS, SigChecker(), sv)
                except ScriptError:
                    pass          # any other exception type is a bug and fails the test


if __name__ == "__main__":
    unittest.main()
