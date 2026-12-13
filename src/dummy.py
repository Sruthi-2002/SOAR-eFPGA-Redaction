"""
dummy.py  —  SOAR's dummy-input obfuscation (Section V-C / Table 6 of the paper).

Large eFPGA fabrics leave most I/O pads unused (the paper notes >70%). SOAR repurposes
them as *dummy inputs* tied to don't-cares. To the black-box attacker these look like real
inputs, so the on-set it must enumerate expands by ~2^(#dummies), and the number of oracle
queries a FuncTeller-style attack needs grows exponentially with the number of dummy
inputs added — which is the trend the paper reports (their Table 6 regression fits).
"""
from __future__ import annotations
from typing import Callable, List

from functeller import Oracle, functeller_attack


def dummy_scaling(fn: Callable[[List[int]], int], n_real: int, dummy_counts: List[int],
                  seed: int = 0) -> List[dict]:
    """Baseline (undefended) attack query count vs number of dummy inputs."""
    rows = []
    for d in dummy_counts:
        orc = Oracle(fn, n_real, dummies=d)
        tss = orc.true_on_set_size()
        r = functeller_attack(Oracle(fn, n_real, dummies=d), monitor=None, soar=False,
                              seed=seed, max_queries=20_000_000, true_on_set_size=tss)
        rows.append({"dummies": d, "n_total": n_real + d, "on_set": tss,
                     "queries": r["queries"], "recovered": r["recovered"]})
    return rows


if __name__ == "__main__":
    def f(x): return 1 if (x[0] ^ x[1]) and (x[2] | x[3]) else 0   # 4-input module
    rows = dummy_scaling(f, 4, [0, 1, 2, 3, 4])
    print("dummies  n_total  on_set  queries")
    prev = None
    for r in rows:
        growth = f"  (x{r['queries']/prev:.1f})" if prev else ""
        print(f"   {r['dummies']:2}      {r['n_total']:2}      {r['on_set']:4}   "
              f"{r['queries']:7}{growth}")
        prev = r["queries"]
