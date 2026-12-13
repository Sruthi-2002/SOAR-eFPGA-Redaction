"""
mapping.py  —  the legitimate designer's flow: map a target module onto the fabric.

"Exact synthesis": find a bitstream (config) that makes the fabric compute the target
function on every input. This is the open-source stand-in for OpenFPGA/VPR packing +
place + route. It is solved with a SAT CEGIS loop (counterexample-guided):

  1. keep a set of input/output samples of the target;
  2. ask the SAT solver for a bitstream consistent with those samples;
  3. verify the candidate against the full truth table;
  4. on a mismatch, add that input as a new sample and repeat.

If the solver returns UNSAT, the fabric is too small to hold the module (the designer
would grow the fabric, exactly as the paper's flow picks the smallest viable fabric).
"""
from __future__ import annotations
import random
from typing import Callable, List, Optional, Tuple

from pysat.solvers import Glucose3

from fabric import Fabric
from cnf import VarPool, encode_fabric, force_output


def _extract_bits(model_set, key_vars) -> List[int]:
    return [1 if v in model_set else 0 for v in key_vars]


def solve_mapping(fab: Fabric, target: Callable[[List[int]], List[int]],
                  seed: int = 0, max_iters: int = 2000
                  ) -> Tuple[Optional[List[int]], int, str]:
    """
    Returns (bitstream or None, cegis_iterations, status).
    status in {"mapped", "infeasible", "exhausted"}.
    """
    rng = random.Random(seed)
    vp = VarPool()
    key_vars = [vp.new() for _ in range(fab.bitstream_len())]

    all_inputs = [[(m >> i) & 1 for i in range(fab.n_in)] for m in range(1 << fab.n_in)]
    samples = []
    # seed with a couple of random patterns
    for _ in range(min(2, len(all_inputs))):
        x = rng.choice(all_inputs)
        samples.append((x, target(x)))

    for it in range(1, max_iters + 1):
        vp2 = VarPool()
        kv = [vp2.new() for _ in range(fab.bitstream_len())]
        clauses: List[List[int]] = []
        for (x, y) in samples:
            outs = encode_fabric(fab, kv, [('c', b) for b in x], vp2, clauses)
            force_output(outs, y, clauses)
        s = Glucose3(bootstrap_with=clauses)
        sat = s.solve()
        if not sat:
            s.delete()
            return None, it, "infeasible"
        model = set(v for v in s.get_model() if v > 0)
        s.delete()
        bits = _extract_bits(model, kv)
        # verify against the full truth table
        bad = None
        for x in all_inputs:
            if fab.evaluate(bits, x) != target(x):
                bad = x
                break
        if bad is None:
            return bits, it, "mapped"
        samples.append((bad, target(bad)))
    return None, max_iters, "exhausted"


if __name__ == "__main__":
    # full adder: sum = x0^x1^x2, carry = majority
    def full_adder(x):
        s = x[0] ^ x[1] ^ x[2]
        c = 1 if (x[0] + x[1] + x[2]) >= 2 else 0
        return [s, c]

    for widths, k in [([2], 3), ([3, 2], 3), ([4, 3, 2], 2)]:
        fab = Fabric(3, 2, widths, k)
        bits, iters, st = solve_mapping(fab, full_adder, seed=1)
        ok = bits is not None and all(
            fab.evaluate(bits, [(m >> i) & 1 for i in range(3)]) == full_adder([(m >> i) & 1 for i in range(3)])
            for m in range(8))
        print(f"widths={widths} k={k}: {st} in {iters} iters, correct={ok}, "
              f"keyspace=2^{fab.bitstream_len()}")
