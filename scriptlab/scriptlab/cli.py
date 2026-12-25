import argparse
import sys

from . import difftest
from .interpreter import BASE, TxChecker, WITNESS_V0, SigChecker, eval_script
from .opcodes import opname
from .script import ScriptError, assemble, cast_to_bool, disassemble


def cmd_run(a):
    flags = difftest.flag_set(a.flags) if a.flags != "none" else frozenset()
    script = assemble(a.script)
    stack = [bytes.fromhex(x) if x != "-" else b"" for x in a.stack.split(",")] if a.stack else []
    print(f"script: {disassemble(script)}\n")

    def trace(step, opcode, data, st, alt, executing):
        label = opname(opcode) if data is None else ("push 0x" + data.hex() if data else "OP_0")
        print(f"{step:>3} {'  ' if executing else '--'} {label:<24} [{' '.join(x.hex() or '<>' for x in st)}]")
    try:
        eval_script(stack, script, flags, SigChecker(), WITNESS_V0 if a.witness else BASE, trace)
    except ScriptError as e:
        print(f"\nFAILED: {e.code} {e}")
        return 1
    ok = bool(stack) and cast_to_bool(stack[-1])
    print(f"\nfinal stack top is {'TRUE' if ok else 'FALSE or empty'}")
    return 0 if ok else 1


def cmd_fuzz(a):
    flags = a.flags
    from .backends import RegtestBackend, SelfBackend
    backend = SelfBackend(difftest.flag_set(flags)) if a.dry_run else \
        RegtestBackend(a.cli_path, tuple(a.cli_arg or ["-regtest"]), a.wallet)
    stats, mism = difftest.run(backend, a.count, a.seed, flags, a.batch, a.out)
    print("\nsummary:", dict(stats))
    if a.dry_run:
        print("(dry run: compared scriptlab with itself; this only exercises the plumbing)")
    return 1 if mism else 0


def cmd_vectors(a):
    from .vectors import run_file
    counts, failures = run_file(a.path, a.verbose)
    return 1 if failures else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="scriptlab", description="Bitcoin Script engine + differential tester")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="execute a script and print a step-by-step stack trace")
    r.add_argument("script", help="e.g. \"2 3 ADD 5 EQUAL\"  (tokens: OP_X, ints, 0xHEX, raw:HEX)")
    r.add_argument("--stack", help="initial stack, comma separated hex, bottom to top ('-' = empty item)")
    r.add_argument("--flags", choices=["standard", "consensus", "none"], default="standard")
    r.add_argument("--witness", action="store_true", help="evaluate as witness v0 (enables MINIMALIF rule)")
    r.set_defaults(fn=cmd_run)
    f = sub.add_parser("fuzz", help="differential-test against Bitcoin Core on regtest")
    f.add_argument("--count", type=int, default=400)
    f.add_argument("--seed", type=int, default=1)
    f.add_argument("--flags", choices=["standard", "consensus"], default="standard")
    f.add_argument("--batch", type=int, default=40)
    f.add_argument("--out", default="mismatches")
    f.add_argument("--cli-path", default="bitcoin-cli")
    f.add_argument("--cli-arg", action="append", help="extra bitcoin-cli arg, repeatable (default: -regtest)")
    f.add_argument("--wallet", default="difftest")
    f.add_argument("--dry-run", action="store_true", help="no Core needed; exercises the harness only")
    f.set_defaults(fn=cmd_fuzz)
    v = sub.add_parser("vectors", help="run a Bitcoin Core script_tests.json file")
    v.add_argument("path")
    v.add_argument("--verbose", action="store_true", help="list every failure")
    v.set_defaults(fn=cmd_vectors)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
