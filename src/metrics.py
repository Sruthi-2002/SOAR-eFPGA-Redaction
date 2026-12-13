"""
metrics.py  —  the numbers the redaction papers report.

  * key_space_bits  : number of config bits = log2 of the attacker's search space
  * area proxy      : LUT count and config-bit count (overhead grows the fabric)
  * mapping success : did the designer realise the module on the fabric, and is it correct
  * attack cost     : oracle queries + SAT solve time to recover an equivalent bitstream
"""
from __future__ import annotations
from typing import Callable, List

from fabric import Fabric


def key_space_bits(fab: Fabric) -> int:
    return fab.bitstream_len()


def area_proxy(fab: Fabric) -> dict:
    return {"luts": len(fab.luts), "config_bits": fab.bitstream_len()}


def is_correct(fab: Fabric, bits: List[int], fn: Callable[[List[int]], List[int]]) -> bool:
    if bits is None:
        return False
    return all(
        fab.evaluate(bits, [(m >> i) & 1 for i in range(fab.n_in)])
        == fn([(m >> i) & 1 for i in range(fab.n_in)])
        for m in range(1 << fab.n_in))


def smallest_fabric(n_in: int, n_out: int, k: int = 3) -> Fabric:
    """A one-layer universal fabric: n_out k-LUTs reading the primary inputs (k>=n_in)."""
    assert k >= n_in, "single-layer universal fabric needs k >= n_in"
    return Fabric(n_in, n_out, [n_out], k)
