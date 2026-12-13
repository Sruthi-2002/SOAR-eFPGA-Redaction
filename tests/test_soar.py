"""
test_soar.py  —  SOAR reproduction test suite.

Runs under pytest (`pytest -q`) or directly (`python3 tests/test_soar.py`).
Covers the eFPGA-redaction substrate (fabric + mapping) and SOAR's three mechanisms:
Monitor&Block detection, flush-and-reconfigure defense, and dummy-input expansion.
"""
from __future__ import annotations
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "benchmarks"))

from fabric import Fabric
from mapping import solve_mapping
from metrics import is_correct, smallest_fabric
from monitor import MonitorBlock
from functeller import Oracle, functeller_attack
from dummy import dummy_scaling
import functions as F


# ---- eFPGA redaction substrate -------------------------------------------
def test_fabric_mapping_redacts_module():
    n_in, n_out, fn = F.get("full_adder")
    fab = smallest_fabric(n_in, n_out, k=max(3, n_in))
    bits, _, st = solve_mapping(fab, fn, seed=1)
    assert st == "mapped" and is_correct(fab, bits, fn)
    assert fab.bitstream_len() > 0           # the bitstream is the secret key


# ---- SOAR mechanism 1: Monitor & Block (Algorithm 1) ----------------------
def test_mb_silent_on_normal_operation():
    import random
    rng = random.Random(0)
    mon = MonitorBlock(threshold=17)
    for _ in range(500):
        mon.observe([rng.randint(0, 1) for _ in range(12)])
    assert not mon.flag                      # random traffic must not false-trigger


def test_mb_flags_the_attack():
    fn = lambda x: 1 if (sum(x) % 2 == 0 and x[0] == 1) else 0
    mon = MonitorBlock(threshold=17)
    functeller_attack(Oracle(fn, 12), monitor=mon, soar=True, seed=1,
                      true_on_set_size=10**9, max_relocks=1)
    assert mon.flagged_at is not None and mon.flagged_at < 100


# ---- SOAR mechanism 2: flush-and-reconfigure defeats the attack -----------
def test_baseline_attack_recovers_but_soar_defeats_it():
    fn = lambda x: 1 if (sum(x) % 2 == 0 and x[0] == 1) else 0
    tss = Oracle(fn, 12).true_on_set_size()
    base = functeller_attack(Oracle(fn, 12), monitor=None, soar=False, seed=1,
                             true_on_set_size=tss)
    assert base["recovered"]                 # undefended redaction falls
    mon = MonitorBlock(threshold=17)
    soar = functeller_attack(Oracle(fn, 12), monitor=mon, soar=True, seed=1,
                             true_on_set_size=tss)
    assert not soar["recovered"]             # SOAR defeats it
    assert soar["max_leak"] < 0.06           # < 6% leaked before detection (paper)


# ---- SOAR mechanism 3: dummy inputs inflate the attack exponentially ------
def test_dummy_inputs_grow_attack_exponentially():
    fn = lambda x: 1 if (x[0] ^ x[1]) and (x[2] | x[3]) else 0
    rows = dummy_scaling(fn, 4, [0, 2, 4], seed=1)
    q = [r["queries"] for r in rows]
    assert q[1] > q[0] and q[2] > q[1]       # monotonic growth
    assert q[2] > 4 * q[0]                   # faster than linear (≈2^dummies)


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
    sys.exit(0 if _run_all() else 1)
