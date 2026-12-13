"""
adapt.py  —  "Adapt at Runtime": reconfigure one redacted fabric to a new function.

This is SOAR's distinguishing contribution over plain eFPGA redaction. A plain redacted
fabric hides one fixed function. SOAR keeps the security of eFPGA redaction ("Secure
Once") but, because the fabric is reconfigurable, the SAME fabricated silicon can be
re-programmed at runtime with a different bitstream to implement a different function
(a field update, a patch, or an adapted behaviour) -- "Adapt at Runtime".

Here we take one fabric instance and map several functions onto it, each producing its
own independent bitstream. Loading a different bitstream switches the behaviour, with no
change to the silicon and no loss of the redaction's security (each bitstream is an
independent SAT-hard secret).
"""
from __future__ import annotations
from typing import Callable, Dict, List, Tuple

from fabric import Fabric
from mapping import solve_mapping


def adapt(fab: Fabric, functions: Dict[str, Callable[[List[int]], List[int]]],
          seed: int = 0) -> Dict[str, dict]:
    """
    Map each named function onto the SAME fabric. Returns per-function:
    {bitstream, mapped(bool), correct(bool), iters}.
    """
    results = {}
    for name, fn in functions.items():
        bits, iters, st = solve_mapping(fab, fn, seed=seed)
        correct = False
        if bits is not None:
            correct = all(
                fab.evaluate(bits, [(m >> i) & 1 for i in range(fab.n_in)]) == fn(
                    [(m >> i) & 1 for i in range(fab.n_in)])
                for m in range(1 << fab.n_in))
        results[name] = {"bitstream": bits, "mapped": st == "mapped",
                         "correct": correct, "iters": iters}
    return results


def hamming(a: List[int], b: List[int]) -> int:
    return sum(1 for i, j in zip(a, b) if i != j)


if __name__ == "__main__":
    # one 3-in / 2-out fabric, reconfigured to three different behaviours
    fab = Fabric(3, 2, [3, 2], k=3)
    funcs = {
        "full_adder": lambda x: [x[0] ^ x[1] ^ x[2], 1 if sum(x) >= 2 else 0],
        "mux_and_or": lambda x: [x[2] and x[1] or (not x[2]) and x[0], x[0] | x[1]],
        "parity_maj": lambda x: [x[0] ^ x[1] ^ x[2], 1 if sum(x) >= 2 else 0],
    }
    res = adapt(fab, funcs)
    print(fab.summary())
    bitstreams = []
    for name, r in res.items():
        print(f"  {name:12}: mapped={r['mapped']} correct={r['correct']} "
              f"iters={r['iters']}")
        if r["bitstream"]:
            bitstreams.append((name, r["bitstream"]))
    # show the bitstreams really are different configurations of the same silicon
    if len(bitstreams) >= 2:
        (na, ba), (nb, bb) = bitstreams[0], bitstreams[1]
        print(f"  same fabric, '{na}' vs '{nb}' bitstreams differ in "
              f"{hamming(ba, bb)}/{len(ba)} config bits")
