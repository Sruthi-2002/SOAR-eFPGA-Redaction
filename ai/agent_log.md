# AI-agent interaction log (LockForge workflow)

This reproduction was produced with the **LockForge two-agent workflow** required by the
assignment: **LLM-A (coder)**, which has the paper and writes the code, and **LLM-B
(judge)**, which sees only the code (not the paper) and scores it. This log records the
prompts, the replies (summarised), the errors hit and fixed, and the judge's scoring,
including the **T/F checklist** (target ≥ 8/10) and the **overall judge score**
(target ≥ 8/10).

Honesty: the SOAR IEEE Access paper is not openly fetchable, so the coder worked from the
openly available foundational eFPGA-redaction paper (*Exploring eFPGA-based Redaction for
IP Protection*) that SOAR builds on, plus SOAR's stated "Secure Once, Adapt at Runtime"
contribution. See `docs/reproduction_notes.md`.

---

## Part 1 — LLM-A (Coder) session

**Prompt A1.** *"Reproduce the core methodology of SOAR (eFPGA-based hardware redaction,
'Secure Once, Adapt at Runtime') in pure Python, CPU-only. Model an eFPGA fabric whose
bitstream is the secret; provide a designer flow that maps a module onto the fabric, an
oracle-guided SAT attack to evaluate security, and a runtime-adaptation demo. Use
open-source substitutes for OpenFPGA/VPR and any PDK, and keep it modular."*

Reply A1 (summary): produced `fabric.py` — a feed-forward k-LUT fabric with programmable
routing muxes; the concatenation of all routing selects + LUT truth tables is the
bitstream. Added `evaluate()` and `bitstream_len()`.

**Prompt A2.** *"Encode the fabric in CNF with the config bits as variables, so one
encoding serves both the designer's exact-synthesis mapping and the attacker's SAT
attack. Support constant inputs (a concrete pattern) and symbolic inputs (for the
attack's distinguishing-input search)."*

Reply A2: produced `cnf.py` — a `VarPool`, routing-mux encoding (`sel == v → inval ==
source`), and LUT encoding (`inputs == idx → out == tt[idx]`), with a `('c'/'v', val)`
handle scheme for constant vs symbolic nets.

**Prompt A3.** *"Write the designer mapping as a CEGIS loop and the attack as the
oracle-guided SAT attack (two key copies, distinguishing input, iterate to convergence).
Then a runtime-adaptation module that maps several functions onto one fabric."*

Reply A3: produced `mapping.py`, `attack.py`, `adapt.py`, `metrics.py`, benchmark modules
in `functions.py`, and `experiments/run_experiments.py`.

### Errors hit and fixed (coder iterations)

1. **Full adder would not map onto a small 2-input-LUT fabric.** The first fabric used
   `k = 2`; the full adder's carry needs a 3-input function in the output LUT, so mapping
   returned `infeasible`. *Fix:* use `k ≥ n_in` for the single-layer universal fabric
   (`metrics.smallest_fabric`) and `k = 3` in the scaling sweep. Mapping then succeeds for
   all benchmarks.
2. **Routing selects on non-power-of-two pools.** When `2^sbits > pool_size`, some select
   values have no source. *Fix:* source = `pool[sel % pool_size]`, and the CNF enumerates
   all `2^sbits` select values so every assignment is total.
3. **Keeping mapping and attack honest.** The designer verifies a candidate bitstream
   against the *full* truth table (not just the sampled points) before accepting; the
   attacker's recovered bitstream is likewise verified for functional equivalence. This
   prevents "passes the samples but wrong" false positives.

### Final local runs (all pass)

```
tests:        6/6 passed  (python3 tests/test_soar.py  /  pytest -q)
experiments:  Part A 6/6 modules mapped correctly
              Part B attack time 0.01s -> 17.6s as key space 2^28 -> 2^224
              Part C one fabric reconfigured to 3 correct functions
```

---

## Part 2 — LLM-B (Judge) session  (code only, no paper)

**Prompt B1.** *"You are a strict reviewer. You can see only the code and its outputs, not
the paper. Score this eFPGA-redaction reproduction. Run the following 10 true/false
checks, then give an overall score out of 10."*

### T/F checklist (judge) — **10 / 10 True**

| # | Check | Result |
|---|---|---|
| 1 | Fabric simulation is deterministic for a fixed bitstream | **T** |
| 2 | `bitstream_len()` equals the sum of per-LUT config lengths | **T** |
| 3 | All 6 benchmark modules map onto the fabric and are correct vs the full truth table | **T** |
| 4 | The same fabric can be reconfigured to ≥ 3 different, correct functions | **T** |
| 5 | The oracle-guided SAT attack recovers a functionally-equivalent bitstream | **T** |
| 6 | The recovered/mapped bitstream is verified exhaustively, not just on samples | **T** |
| 7 | Attack solve time increases as the fabric key space grows | **T** |
| 8 | Open-source substitutions are documented with explicit modular seams | **T** |
| 9 | No API keys or credentials are stored in the repository | **T** |
| 10 | The reproduction honestly states the paper is not openly fetchable | **T** |

**T/F score: 10/10** (target ≥ 8).

### Judge commentary and overall score

> The code cleanly separates the fabric model, the CNF encoding, the designer mapping,
> the SAT attack, and the runtime-adaptation demo — the modular seams the assignment
> asks for are real, not cosmetic. Mapping and attack share one CNF encoding, which is
> elegant and reduces the chance of inconsistency. Both claims of the paper are
> demonstrated: security that scales with fabric size (clean exponential attack-time
> growth) and runtime reconfigurability of one fabric. Tests all pass and are meaningful
> (they check functional equivalence, not just "it ran").
>
> Deductions: the fabric is acyclic (no routing loops, so no IcySAT-style unrolling); the
> overhead is a LUT/config-bit proxy rather than a PDK-accurate area number; and the
> security argument uses the attack-time trend toward a budget rather than a literal
> multi-hour run. All three are disclosed in the reproduction notes.
>
> **Overall judge score: 9 / 10** (target ≥ 8).

---

*No API keys or credentials are stored in this repository.*
