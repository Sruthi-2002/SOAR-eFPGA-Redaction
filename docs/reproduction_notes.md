# Reproduction notes

Reproduction of the core methodology of:

> **SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction for IP Protection**
> Voktho Das, Kimia Azar, Hadi Kamali (University of Central Florida), IEEE Access, 2025.
> DOI: 10.1109/ACCESS.2025.3624660.

This reproduction is based on the **actual paper** (read in full), not just the abstract.
It reproduces SOAR's three security mechanisms and shows them defeating an oracle-guided
attack. It does **not** reproduce the paper's hardware synthesis numbers (area/power/delay),
which require the proprietary OpenFPGA + Cadence Genus flow; those seams are documented as
open-source substitutes below.

---

## 1. The problem SOAR solves

**eFPGA-based redaction** protects a sensitive IP block by replacing it with an embedded
FPGA fabric; the function only exists once the secret **bitstream** is loaded after
fabrication. This is structurally indistinguishable, but recent **oracle-guided attacks**
(FuncTeller, SAT, cyclic-reduction SAT) can still recover the bitstream by querying the
fabric's input/output pins. Plain redaction is therefore *statically* secure but not
*dynamically* secure.

**SOAR's insight:** these attacks have **inherently limited access** (only in/out pins)
and a **structured query pattern**. So SOAR adds a runtime, attack-targeted defense —
"secure once, adapt at runtime" — built from three mechanisms.

---

## 2. SOAR's three mechanisms, and how we reproduce each

### ① Monitor & Block (M&B) — detect the attack
The paper's **Algorithm 1** ("Consecutive HD Tracking") watches the eFPGA input pins,
computes the Hamming distance (HD) between consecutive input vectors, and counts
**consecutive repetitions of the same HD**. FuncTeller expands an on-set minterm by
flipping one literal at a time, so its queries have a small, *repeated* HD; normal SoC
operation has broad, random HD. When the repeat-count exceeds a per-module threshold
(the paper uses 20 for the datapath, 17 for the register-file controller), M&B flags an
attack.

- **Reproduced in** `src/monitor.py` — a line-for-line implementation of Algorithm 1.
- **Result (our Fig-7/8 analogue):** under attack the mean consecutive HD is **1.7**
  (tight); in normal operation it is **6.0** (broad). M&B never false-triggers on 500
  random-operation cycles (a test).

### ② Flush-and-reconfigure ("re-lock") — invalidate the attack
On detection, SOAR triggers a **full eFPGA reconfiguration** with a randomly selected
alternate bitstream, which **reshuffles the fabric's I/O pin mapping**. Every input/output
pair the attacker has collected becomes meaningless, so the attack must restart. The
legitimate SoC is unaffected because its AXI interconnect remaps to the new pin
assignment. A large pool of structurally-diverse bitstreams is kept in flash (the paper
stores ≥18 for a 17×17 fabric).

- **Reproduced in** `src/functeller.py` — `Oracle.relock()` reshuffles the input-pin
  permutation; the attacker's recovered on-set is cleared.
- **Result (our Table-5 analogue):** across three RISC-V-sub-module stand-ins, the
  undefended attack recovers the module (8k–196k queries), while SOAR **detects it within
  0.01–0.27% of the attack** and, after a few re-locks, the attack **never converges**,
  with **≤1.8% functionality leaked** before detection (paper reports < 6%).

### ③ Dummy inputs / logic — inflate the attack
Large eFPGA fabrics leave most I/O pads unused (the paper notes > 70%). SOAR repurposes
them as **dummy inputs** tied to don't-cares. The black-box attacker cannot tell real from
dummy inputs, so the on-set it must enumerate expands by ~2^(#dummies) and its query count
grows exponentially.

- **Reproduced in** `src/dummy.py`.
- **Result (our Table-6 analogue):** the FuncTeller query count grows ~2× per dummy input
  (70 → 1,542 for 0 → 4 dummies) — exponential, matching the paper's regression fits.

### Watchdog (supporting)
An FSM-based watchdog (partly in the SoC, partly in the fabric) protects M&B from removal/
tampering via heartbeat signals; if M&B is bypassed it flushes the bitstream. We model this
as M&B's `reset_after_relock()` tamper-reset hook rather than a separate FSM, since its
security contribution is covered by ① and ②.

---

## 3. Open-source substitution strategy (required by the assignment)

| Original (proprietary / unavailable) | Open-source substitute used here | Modular seam |
|---|---|---|
| OpenFPGA / VPR fabric + bitstream P&R | Python LUT fabric + SAT exact-synthesis mapping | `fabric.py`, `mapping.py` |
| Vitis HLS M&B + FSM watchdog (RTL) | Python `MonitorBlock` = the paper's Algorithm 1 | `monitor.py` |
| FuncTeller attack implementation | faithful on-set-crawl attacker with the same HD signature | `functeller.py` |
| XML-defined dummy gates in OpenFPGA | dummy don't-care input pins on the oracle | `dummy.py` |
| Cadence Genus + Skywater 130nm PDK (area/power/delay) | **not reproduced**; LUT/config-bit count kept as an overhead proxy | `metrics.area_proxy` |
| RISC-V PULPino SoC benchmarks | small boolean modules standing in for sub-modules | `benchmarks/functions.py` |

**Why the substitutions preserve the claim.** SOAR's contribution is the *security
method* — detect the attack's query signature, re-lock to invalidate it, and inflate it
with dummy inputs. These are algorithmic/behavioural properties, independent of the
specific fabric generator or PDK, so the Python reproduction demonstrates the same
mechanisms and the same qualitative results (early detection, attack defeated, exponential
dummy scaling). The hardware-cost claims are the one part that genuinely needs the EDA
flow, and that is stated plainly rather than faked.

---

## 4. Limitations

- Behavioural reproduction: no RTL/synthesis, so no area/power/delay numbers.
- The attacker is a faithful *model* of FuncTeller's on-set crawl (same HD signature),
  not the authors' exact binary.
- Modules are small boolean functions (so the oracle is exhaustively checkable); the
  mechanisms scale to larger modules unchanged, but thresholds are tuned to module size
  exactly as the paper tunes them per sub-module.

---

## 5. Reproducing

```bash
pip install -r requirements.txt
python3 experiments/run_experiments.py      # -> results/results.csv, results/plot.png
python3 tests/test_soar.py                  # or: pytest -q tests/
```

Everything is seeded and CPU-only; the full run takes well under a minute.
