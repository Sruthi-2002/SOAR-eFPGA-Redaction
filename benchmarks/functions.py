"""
functions.py  —  small "sensitive modules" to redact onto the fabric.

These stand in for the proprietary IP blocks a designer would redact. They are kept
small (<= 4 inputs) so the SAT mapping and SAT attack run quickly on a CPU, while still
covering the function classes used in the redaction papers (arithmetic, comparison,
control/mux, and a crypto S-box slice).
"""
from __future__ import annotations

# AES S-box low nibble -> used for a 4-in/4-out crypto slice (first 16 entries, low bits)
_AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
]


def _bits(v, n):
    return [(v >> i) & 1 for i in range(n)]


BENCHMARKS = {
    # name: (n_in, n_out, function)
    "full_adder": (3, 2, lambda x: [x[0] ^ x[1] ^ x[2], 1 if sum(x) >= 2 else 0]),
    "maj_parity": (3, 2, lambda x: [1 if sum(x) >= 2 else 0, x[0] ^ x[1] ^ x[2]]),
    "mux21":      (3, 1, lambda x: [(x[0] if x[2] == 0 else x[1])]),
    "cmp2":       (4, 2, lambda x: [                       # a=x1x0, b=x3x2
        1 if (x[0] + 2 * x[1]) > (x[2] + 2 * x[3]) else 0,   # a > b
        1 if (x[0] + 2 * x[1]) == (x[2] + 2 * x[3]) else 0,  # a == b
    ]),
    "mult2":      (4, 4, lambda x: _bits((x[0] + 2 * x[1]) * (x[2] + 2 * x[3]), 4)),
    "sbox_slice": (4, 4, lambda x: _bits(_AES_SBOX[x[0] + 2 * x[1] + 4 * x[2] + 8 * x[3]] & 0xF, 4)),
}


def get(name):
    n_in, n_out, fn = BENCHMARKS[name]
    return n_in, n_out, fn


if __name__ == "__main__":
    for name, (n_in, n_out, fn) in BENCHMARKS.items():
        y0 = fn([0] * n_in)
        print(f"{name:12} {n_in}-in {n_out}-out   f(0..0)={y0}")
