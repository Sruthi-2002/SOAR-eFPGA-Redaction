"""
attack.py  —  oracle-guided SAT attack on the redacted fabric (security evaluation).

Threat model (from the eFPGA-redaction literature): the attacker has the fabric netlist
(blank, no bitstream) and an *oracle* — an unlocked chip they can query input -> output.
They do NOT know the bitstream. The bitstream is the key. This is the same oracle-guided
SAT attack used against logic locking (Subramanyan et al., HOST'15):

  1. find a "distinguishing input" on which two bitstreams, both consistent with all
     observations so far, produce different outputs;
  2. query the oracle on it and record the real output;
  3. constrain both bitstream copies to match; repeat until no distinguishing input
     exists -> every consistent bitstream is functionally correct.

The number of oracle queries and the solve time are the security metrics. The key point
of eFPGA redaction is that these grow fast with fabric size, so a large-enough fabric is
infeasible to attack.
"""
from __future__ import annotations
import time
from typing import Callable, List, Tuple

from pysat.solvers import Glucose3

from fabric import Fabric
from cnf import VarPool, encode_fabric, force_output


def _xor(d, a, b, clauses):
    clauses.append([-d, a, b]); clauses.append([-d, -a, -b])
    clauses.append([d, -a, b]); clauses.append([d, a, -b])


def sat_attack(fab: Fabric, oracle: Callable[[List[int]], List[int]],
               time_budget: float = 60.0, max_queries: int = 5000
               ) -> dict:
    """
    Returns a dict with: queries, elapsed, status ("broken"/"timeout"/"query_cap"),
    recovered (bitstream or None), equivalent (bool).
    status "broken" means the attacker fully recovered a functionally-equivalent key.
    """
    observed: List[Tuple[List[int], List[int]]] = []
    t0 = time.time()
    status = "broken"
    queries = 0

    while True:
        if time.time() - t0 > time_budget:
            status = "timeout"; break
        if queries >= max_queries:
            status = "query_cap"; break

        # Build the distinguishing-input miter: two keys K1,K2; same symbolic input;
        # both agree with all observations; ask for an input where they differ.
        vp = VarPool()
        k1 = [vp.new() for _ in range(fab.bitstream_len())]
        k2 = [vp.new() for _ in range(fab.bitstream_len())]
        in_vars = [vp.new() for _ in range(fab.n_in)]
        in_handles = [('v', v) for v in in_vars]
        clauses: List[List[int]] = []

        o1 = encode_fabric(fab, k1, in_handles, vp, clauses)
        o2 = encode_fabric(fab, k2, in_handles, vp, clauses)
        diffs = []
        for a, b in zip(o1, o2):
            d = vp.new(); _xor(d, a[1], b[1], clauses); diffs.append(d)
        clauses.append(diffs[:])   # at least one output differs

        # both keys must reproduce every observation
        for (x, y) in observed:
            for key in (k1, k2):
                outs = encode_fabric(fab, key, [('c', b) for b in x], vp, clauses)
                force_output(outs, y, clauses)

        s = Glucose3(bootstrap_with=clauses)
        if not s.solve():
            s.delete(); status = "broken"; break    # converged: no distinguishing input
        model = set(v for v in s.get_model() if v > 0)
        s.delete()
        x_d = [1 if v in model else 0 for v in in_vars]
        observed.append((x_d, oracle(x_d)))
        queries += 1

    elapsed = time.time() - t0

    # Recover one consistent bitstream and check it is functionally equivalent.
    recovered, equivalent = None, False
    if status == "broken":
        vp = VarPool()
        key = [vp.new() for _ in range(fab.bitstream_len())]
        clauses = []
        for (x, y) in observed:
            outs = encode_fabric(fab, key, [('c', b) for b in x], vp, clauses)
            force_output(outs, y, clauses)
        s = Glucose3(bootstrap_with=clauses)
        if s.solve():
            model = set(v for v in s.get_model() if v > 0)
            recovered = [1 if v in model else 0 for v in key]
            equivalent = all(
                fab.evaluate(recovered, [(m >> i) & 1 for i in range(fab.n_in)])
                == oracle([(m >> i) & 1 for i in range(fab.n_in)])
                for m in range(1 << fab.n_in))
        s.delete()

    return {"queries": queries, "elapsed": elapsed, "status": status,
            "recovered": recovered, "equivalent": equivalent}


if __name__ == "__main__":
    def full_adder(x):
        return [x[0] ^ x[1] ^ x[2], 1 if sum(x) >= 2 else 0]

    for widths, k in [([2], 3), ([3, 2], 3), ([3, 3, 2], 3)]:
        fab = Fabric(3, 2, widths, k)
        r = sat_attack(fab, full_adder, time_budget=30)
        print(f"widths={widths} k={k} keyspace=2^{fab.bitstream_len():>3}: "
              f"{r['status']:8} queries={r['queries']:>3} "
              f"time={r['elapsed']:.2f}s equiv={r['equivalent']}")
