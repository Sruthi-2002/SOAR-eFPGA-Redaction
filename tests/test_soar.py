"""
test_soar.py  —  SOAR reproduction test suite.

Runs under pytest (`pytest -q`) or directly (`python3 tests/test_soar.py`).
Covers: fabric simulation, designer mapping (redaction), runtime adaptation,
the SAT attack (security), and the security-scaling property.
"""
from __future__ import annotations
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "benchmarks"))

from fabric import Fabric
from mapping import solve_mapping
from attack import sat_attack
from adapt import adapt, hamming
from metrics import is_correct, smallest_fabric, key_space_bits
import functions as F


def _all_inputs(n):
    return [[(m >> i) & 1 for i in range(n)] for m in range(1 << n)]


def test_fabric_deterministic():
    fab = Fabric(3, 2, [3, 2], k=3)
    bits = [1, 0] * (fab.bitstream_len() // 2) + [0] * (fab.bitstream_len() % 2)
    for x in _all_inputs(3):
        assert fab.evaluate(bits, x) == fab.evaluate(bits, x)


def test_bitstream_length_matches_layout():
    fab = Fabric(4, 2, [3, 2], k=3)
    total = sum(fab.lut_cfg_len(e) for e in fab.luts)
    assert total == fab.bitstream_len()


def test_mapping_all_benchmarks_correct():
    for name in F.BENCHMARKS:
        n_in, n_out, fn = F.get(name)
        fab = smallest_fabric(n_in, n_out, k=max(3, n_in))
        bits, iters, st = solve_mapping(fab, fn, seed=1)
        assert st == "mapped", f"{name} failed to map ({st})"
        assert is_correct(fab, bits, fn), f"{name} mapped incorrectly"


def test_adaptation_same_fabric_many_functions():
    fab = Fabric(3, 2, [3, 2], k=3)
    funcs = {
        "fa":  F.get("full_adder")[2],
        "mp":  F.get("maj_parity")[2],
        "mux": lambda x: [(x[0] if x[2] == 0 else x[1]), x[0] & x[1]],
    }
    res = adapt(fab, funcs, seed=2)
    streams = []
    for name, r in res.items():
        assert r["mapped"] and r["correct"], f"adaptation of {name} failed"
        streams.append(r["bitstream"])
    # the same silicon holds genuinely different configurations
    assert hamming(streams[0], streams[1]) > 0


def test_attack_recovers_small_fabric():
    fab = Fabric(3, 2, [2], k=3)
    r = sat_attack(fab, F.get("full_adder")[2], time_budget=30)
    assert r["status"] == "broken"
    assert r["equivalent"], "recovered bitstream is not functionally equivalent"


def test_security_scales_with_fabric_size():
    fn = F.get("full_adder")[2]
    small = sat_attack(Fabric(3, 2, [2], k=3), fn, time_budget=30)
    large = sat_attack(Fabric(3, 2, [3, 3, 2], k=3), fn, time_budget=60)
    # bigger fabric => bigger key space AND more attack effort
    assert key_space_bits(Fabric(3, 2, [3, 3, 2], k=3)) > key_space_bits(Fabric(3, 2, [2], k=3))
    assert large["elapsed"] > small["elapsed"]


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t(); print(f"  PASS  {t.__name__}"); passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
        except Exception as e:
            print(f"  ERROR {t.__name__}: {type(e).__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed")
    return passed == len(tests)


if __name__ == "__main__":
    ok = _run_all()
    sys.exit(0 if ok else 1)
