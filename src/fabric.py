"""
fabric.py  —  a small, CPU-only embedded-FPGA (eFPGA) fabric model.

Part of the SOAR reproduction:
  "SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction for IP Protection"
  (IEEE Access 2025), reproduced following the LockForge agent workflow.

Hardware redaction hides a sensitive module by removing it from the ASIC and
replacing it with a *reconfigurable* eFPGA fabric. The function only exists once a
*bitstream* (the configuration) is loaded after fabrication. Without the bitstream an
attacker sees a generic, blank fabric. The bitstream is the secret ("key").

This is an open-source substitute for a full OpenFPGA/VPR fabric (see
docs/reproduction_notes.md). It models the two things that matter for the security and
runtime-adaptation arguments:

  * programmable ROUTING   — each LUT input is a mux that selects one source net from
                             the nets available before it (select bits are config bits);
  * programmable LOGIC     — each LUT's truth table is config bits.

The fabric is a feed-forward network of k-input LUTs arranged in layers (an acyclic
mapped combinational function, which is what a redacted combinational module becomes).
The whole configuration (all routing selects + all truth tables) is the bitstream.
"""
from __future__ import annotations
import math
from dataclasses import dataclass
from typing import List


def _sbits(pool_size: int) -> int:
    return max(1, math.ceil(math.log2(pool_size))) if pool_size > 1 else 1


@dataclass
class Lut:
    layer: int
    pool: List[int]        # source net ids this LUT may route each input from
    sbits: int             # select bits per input
    out_net: int           # net id this LUT drives


class Fabric:
    """
    A parametric eFPGA fabric.

    n_in     : primary inputs
    n_out    : primary outputs (= width of the last layer)
    widths   : LUTs per layer, e.g. [4, 3, 2]  (last entry must equal n_out)
    k        : inputs per LUT
    """
    def __init__(self, n_in: int, n_out: int, widths: List[int], k: int = 2):
        assert widths and widths[-1] == n_out, "last layer width must equal n_out"
        self.n_in = n_in
        self.n_out = n_out
        self.widths = list(widths)
        self.k = k
        self.luts: List[Lut] = []
        next_net = n_in
        for l, w in enumerate(widths):
            # nets available to a LUT in layer l: primary inputs + all earlier LUT outputs
            pool = list(range(n_in))
            for e in self.luts:
                if e.layer < l:
                    pool.append(e.out_net)
            sb = _sbits(len(pool))
            for _ in range(w):
                self.luts.append(Lut(layer=l, pool=pool, sbits=sb, out_net=next_net))
                next_net += 1
        self.out_nets = [e.out_net for e in self.luts if e.layer == len(widths) - 1]

    # ---- bitstream layout --------------------------------------------------
    def lut_cfg_len(self, lut: Lut) -> int:
        return self.k * lut.sbits + (1 << self.k)   # selects + truth table

    def bitstream_len(self) -> int:
        return sum(self.lut_cfg_len(e) for e in self.luts)

    def _slices(self):
        """Yield (lut, sel_bit_ranges[list of (start,width)], tt_range(start,width))."""
        off = 0
        for e in self.luts:
            sels = []
            for _ in range(self.k):
                sels.append((off, e.sbits)); off += e.sbits
            tt = (off, 1 << self.k); off += (1 << self.k)
            yield e, sels, tt

    # ---- simulation --------------------------------------------------------
    def evaluate(self, bits: List[int], x: List[int]) -> List[int]:
        """Run the configured fabric on input vector x (list of 0/1)."""
        assert len(bits) == self.bitstream_len()
        assert len(x) == self.n_in
        val = {i: int(x[i]) for i in range(self.n_in)}
        for e, sels, tt in self._slices():
            idx = 0
            for bit_i, (s, w) in enumerate(sels):
                selv = 0
                for b in range(w):
                    selv |= (bits[s + b] << b)
                src = e.pool[selv % len(e.pool)]
                idx |= (val[src] << bit_i)
            val[e.out_net] = bits[tt[0] + idx]
        return [val[o] for o in self.out_nets]

    def truth_table(self, bits: List[int]) -> List[List[int]]:
        """Full output truth table over all 2^n_in inputs (small fabrics only)."""
        out = []
        for m in range(1 << self.n_in):
            x = [(m >> i) & 1 for i in range(self.n_in)]
            out.append(self.evaluate(bits, x))
        return out

    def summary(self) -> str:
        return (f"Fabric(n_in={self.n_in}, n_out={self.n_out}, widths={self.widths}, "
                f"k={self.k}): {len(self.luts)} LUTs, "
                f"{self.bitstream_len()} config bits "
                f"(key space 2^{self.bitstream_len()})")


if __name__ == "__main__":
    fab = Fabric(n_in=3, n_out=2, widths=[3, 2], k=2)
    print(fab.summary())
    import random
    rng = random.Random(0)
    bits = [rng.randint(0, 1) for _ in range(fab.bitstream_len())]
    print("eval(101) =", fab.evaluate(bits, [1, 0, 1]))
    print("deterministic:", fab.evaluate(bits, [1, 0, 1]) == fab.evaluate(bits, [1, 0, 1]))
