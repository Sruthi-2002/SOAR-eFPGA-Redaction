"""
functeller.py  —  oracle-guided attacker + the SOAR defense loop.

Models the FuncTeller-style black-box attack SOAR defends against (Zhou et al.;
the case study in the SOAR paper). The attacker treats the redacted eFPGA module as a
black box with input/output pins:

  1. probe random inputs until an on-set minterm (output = 1) is found;
  2. expand it by flipping literals one at a time, querying the oracle, growing the
     recovered on-set via Hamming-distance-1 adjacency (a breadth-first crawl).

That literal-flipping crawl applies input vectors with a small, repeated Hamming
distance — the exact signature SOAR's Monitor & Block detects (see monitor.py).

The `Oracle` here is the attacker's view of the redacted fabric. SOAR's
flush-and-reconfigure "re-lock" is modelled faithfully: on attack detection the fabric
is reconfigured with a different bitstream and its I/O pin mapping is reshuffled, which
invalidates every input/output pair the attacker has collected (the legitimate SoC is
unaffected because its interconnect remaps with the new bitstream).
"""
from __future__ import annotations
import random
from typing import Callable, List, Optional


def bits(m: int, n: int) -> List[int]:
    return [(m >> i) & 1 for i in range(n)]


class Oracle:
    """Attacker's black-box view of a redacted module (optionally with dummy inputs)."""
    def __init__(self, fn: Callable[[List[int]], int], n_real: int, dummies: int = 0):
        self.fn = fn
        self.n_real = n_real
        self.dummies = dummies
        self.n = n_real + dummies
        self.perm = list(range(self.n))          # I/O pin mapping the attacker sees

    def query(self, x: List[int]) -> int:
        xp = [x[self.perm[i]] for i in range(self.n)]   # undo the pin mapping
        return self.fn(xp[:self.n_real])                 # dummy pins are don't-cares

    def relock(self, rng: random.Random):
        """SOAR flush-and-reconfigure: reshuffle pin mapping -> attacker data invalid."""
        rng.shuffle(self.perm)

    def true_on_set_size(self) -> int:
        return sum(1 for m in range(1 << self.n) if self.query(bits(m, self.n)) == 1)


def functeller_attack(oracle: Oracle, monitor=None, soar: bool = False,
                      seed: int = 0, max_queries: int = 400000, max_relocks: int = 6,
                      true_on_set_size: Optional[int] = None) -> dict:
    """
    Run the attack. With `monitor` + `soar=True`, SOAR's M&B + re-lock defends the fabric.
    Returns queries, relocks, leakage (max on-set fraction recovered before a re-lock),
    recovered (did the attacker fully recover the on-set), and the detection query index.
    """
    rng = random.Random(seed)
    n = oracle.n
    if true_on_set_size is None:
        true_on_set_size = oracle.true_on_set_size()
    on_set, frontier = set(), []
    queries, relocks, max_leak = 0, 0, 0.0

    def q(m):
        nonlocal queries, relocks, max_leak
        queries += 1
        x = bits(m, n)
        y = oracle.query(x)
        if monitor is not None and monitor.observe(x) and soar:
            max_leak = max(max_leak, len(on_set) / max(1, true_on_set_size))
            oracle.relock(rng); relocks += 1; monitor.reset_after_relock()
            on_set.clear(); frontier.clear()
        return y

    while queries < max_queries:
        if soar and relocks >= max_relocks:
            break                                  # attack repeatedly re-locked -> defeated
        if not frontier:
            m = rng.randrange(1 << n)
            if q(m) == 1:
                on_set.add(m); frontier.append(m)
            if not soar and len(on_set) >= true_on_set_size:
                break
            continue
        m = frontier.pop(0)
        for i in range(n):                         # test each literal against the cube
            q(m)                                   # re-query the base cube ...
            m2 = m ^ (1 << i)                      # ... then the single-literal flip
            if q(m2) == 1 and m2 not in on_set:    # -> every transition is Hamming-distance 1
                on_set.add(m2); frontier.append(m2)
        if not soar and len(on_set) >= true_on_set_size and not frontier:
            break

    max_leak = max(max_leak, len(on_set) / max(1, true_on_set_size))
    return {"queries": queries, "relocks": relocks, "max_leak": max_leak,
            "recovered": len(on_set) >= true_on_set_size,
            "flagged_at": getattr(monitor, "flagged_at", None),
            "true_on_set_size": true_on_set_size}


if __name__ == "__main__":
    from monitor import MonitorBlock
    # a 12-input redacted function
    def f(x): return 1 if (sum(x) % 2 == 0 and x[0] == 1) else 0
    N = 12
    base = Oracle(f, N)
    tss = base.true_on_set_size()

    # (1) no defense -> attacker recovers the function
    r1 = functeller_attack(Oracle(f, N), monitor=None, soar=False, true_on_set_size=tss)
    print(f"baseline   : recovered={r1['recovered']} queries={r1['queries']}")

    # (2) SOAR -> M&B detects early, re-lock defeats the attack
    mon = MonitorBlock(threshold=17)
    r2 = functeller_attack(Oracle(f, N), monitor=mon, soar=True, true_on_set_size=tss)
    print(f"with SOAR  : recovered={r2['recovered']} relocks={r2['relocks']} "
          f"detected@query={r2['flagged_at']} leak={r2['max_leak']*100:.1f}%")
