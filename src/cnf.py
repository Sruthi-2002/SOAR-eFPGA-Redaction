"""
cnf.py  —  CNF encoding of a configured eFPGA fabric.

The fabric's behaviour is encoded with the *config bits as Boolean variables* (the
"key"). This single encoding powers both:
  * the designer's exact mapping  (find a bitstream that matches a target truth table), and
  * the attacker's SAT attack      (recover a bitstream from oracle I/O).

A "handle" is a value on a net: ('c', 0/1) for a constant, ('v', varid) for a variable.
Primary inputs may be constants (a concrete pattern) or variables (symbolic, for the
attack's distinguishing-input search). Every LUT output is a fresh variable.
"""
from __future__ import annotations
from typing import List, Tuple

Handle = Tuple[str, int]


class VarPool:
    def __init__(self):
        self.n = 0

    def new(self) -> int:
        self.n += 1
        return self.n


def _sel_blocker(sel_vars: List[int], value: int) -> List[int]:
    """Literals whose OR is true exactly when sel_vars != value (little-endian)."""
    lits = []
    for b, v in enumerate(sel_vars):
        bit = (value >> b) & 1
        lits.append(-v if bit == 1 else v)
    return lits


def _eq_const(out: int, c: int, guard: List[int], clauses: List[List[int]]):
    # guard -> (out == c)
    clauses.append(guard + ([out] if c == 1 else [-out]))


def _eq_var(out: int, src: int, guard: List[int], clauses: List[List[int]]):
    # guard -> (out <-> src)
    clauses.append(guard + [-out, src])
    clauses.append(guard + [out, -src])


def encode_fabric(fab, key_vars: List[int], in_handles: List[Handle],
                  vp: VarPool, clauses: List[List[int]]) -> List[Handle]:
    """
    Emit clauses computing the fabric's outputs for one sample.
    key_vars  : one var per config bit (the bitstream being solved for)
    in_handles: n_in handles for the primary inputs (constants or variables)
    Returns the n_out output handles.
    """
    assert len(key_vars) == fab.bitstream_len()
    assert len(in_handles) == fab.n_in
    netval = {i: in_handles[i] for i in range(fab.n_in)}

    for e, sels, tt in fab._slices():
        in_handles_k = []
        for (s, w) in sels:                       # one routed input
            sel_vars = key_vars[s:s + w]
            inval = vp.new()
            for selv in range(1 << w):
                src_net = e.pool[selv % len(e.pool)]
                src = netval[src_net]
                guard = _sel_blocker(sel_vars, selv)
                if src[0] == 'c':
                    _eq_const(inval, src[1], guard, clauses)
                else:
                    _eq_var(inval, src[1], guard, clauses)
            in_handles_k.append(inval)
        # LUT: out <-> tt[index], index = concat(in_handles_k)
        out = vp.new()
        tt_start = tt[0]
        for idx in range(1 << fab.k):
            guard = []
            for b, iv in enumerate(in_handles_k):
                bit = (idx >> b) & 1
                guard.append(-iv if bit == 1 else iv)   # blocker for inputs==idx
            ttv = key_vars[tt_start + idx]
            # guard -> (out <-> ttv)
            clauses.append(guard + [-out, ttv])
            clauses.append(guard + [out, -ttv])
        netval[e.out_net] = ('v', out)

    return [netval[o] for o in fab.out_nets]


def force_output(out_handles: List[Handle], values: List[int], clauses: List[List[int]]):
    """Constrain the fabric outputs to a concrete value vector (I/O observation)."""
    for h, val in zip(out_handles, values):
        assert h[0] == 'v'
        clauses.append([h[1]] if val == 1 else [-h[1]])
