"""
monitor.py  —  SOAR's Monitor & Block (M&B) module.

Faithful reproduction of Algorithm 1, "Consecutive HD Tracking in the M&B Module"
(Das, Azar, Kamali, "SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction
for IP Protection", IEEE Access 2025).

Oracle-guided attacks on eFPGA redaction (e.g. FuncTeller) expand an on-set minterm by
flipping individual literals, so the input vectors they apply to the fabric differ by a
small, *repeated* Hamming distance (HD). Normal SoC operation drives the fabric with
varied, random HD. The M&B module watches the eFPGA's input pins and counts consecutive
repetitions of the same HD; once that count exceeds a threshold, it raises a flag that
tells the SoC an attack is in progress.
"""
from __future__ import annotations
from typing import List, Optional


def hamming(a: List[int], b: List[int]) -> int:
    return sum(1 for i, j in zip(a, b) if i != j)


class MonitorBlock:
    """
    SOAR Algorithm 1. `threshold` is the paper's per-module detection threshold
    (e.g. 20 for the RISC-V datapath, 17 for the register-file controller).
    """
    def __init__(self, threshold: int = 20):
        self.threshold = threshold
        self.prev_inputs: Optional[List[int]] = None
        self.prev_HD: int = 0
        self.counter: int = 0
        self.flag: bool = False
        self.hd_history: List[int] = []
        self.flagged_at: Optional[int] = None   # query index where the alarm first fired
        self._t = 0

    def observe(self, current_inputs: List[int]) -> bool:
        """Feed one eFPGA input vector; return True once an attack is flagged."""
        self._t += 1
        if self.prev_inputs is None:
            self.prev_inputs = list(current_inputs)
            self.prev_HD = 0
            self.hd_history.append(0)
            return self.flag
        HD = hamming(current_inputs, self.prev_inputs)      # Alg.1: XOR + bitwise sum
        if HD == self.prev_HD:                              # consecutive identical HD
            self.counter += 1
        else:
            self.counter = 1
        if self.counter > self.threshold:
            self.flag = True
            if self.flagged_at is None:
                self.flagged_at = self._t
        self.prev_inputs = list(current_inputs)
        self.prev_HD = HD
        self.hd_history.append(HD)
        return self.flag

    def reset_after_relock(self):
        """After a flush-and-reconfigure, the monitor starts fresh on the new fabric."""
        self.prev_inputs = None
        self.prev_HD = 0
        self.counter = 0
        self.flag = False


if __name__ == "__main__":
    import random
    rng = random.Random(0)
    # normal operation: random inputs -> varied HD, should NOT flag
    mon = MonitorBlock(threshold=20)
    for _ in range(200):
        mon.observe([rng.randint(0, 1) for _ in range(8)])
    print("normal operation flagged:", mon.flag, "(expected False)")

    # attack: literal-flipping -> HD=1 repeated, SHOULD flag
    mon2 = MonitorBlock(threshold=20)
    x = [0] * 8
    for i in range(60):
        x = x[:]; x[i % 8] ^= 1          # flip one bit each step -> HD alternates but repeats
        mon2.observe(x)
    print("attack flagged:", mon2.flag, "at query", mon2.flagged_at)
