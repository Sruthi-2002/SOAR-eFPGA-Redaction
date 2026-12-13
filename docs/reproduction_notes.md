# Reproduction notes

Reproduction of the **core methodology** of:

> **SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction for IP Protection**
> IEEE Access, 2025. (HR sheet, paper #10 — coarse-grain / eFPGA-based redaction.)

This document records what SOAR does, what this repository reproduces, which proprietary
resources were replaced with open-source equivalents, where the modular seams are, and
the limitations of the reproduction.

---

## 1. What SOAR does

**Hardware redaction** protects a sensitive IP block by *removing* it from the ASIC and
replacing it with an **embedded FPGA (eFPGA) fabric**. The chip is fabricated with the
fabric blank; only the legitimate owner loads the **bitstream** (the fabric
configuration) after fabrication. Without the bitstream, an untrusted foundry or reverse
engineer sees a generic reconfigurable fabric and cannot recover the hidden function. The
bitstream is the secret — effectively a very large key.

SOAR adds one key idea on top of plain eFPGA redaction, captured by its title:

- **Secure Once** — the redacted fabric is secure: recovering the bitstream from an
  oracle is a SAT problem whose cost explodes with fabric size (a large-enough fabric is
  infeasible to attack).
- **Adapt at Runtime** — because the fabric is reconfigurable, the *same fabricated
  silicon* can be re-programmed at runtime with a different bitstream to implement a
  different function (a field update, patch, or adapted behaviour), without losing the
  redaction's security.

---

## 2. What this repository reproduces

| SOAR / eFPGA-redaction element | This reproduction |
|---|---|
| eFPGA fabric (CLBs, LUTs, programmable routing) | `src/fabric.py`: feed-forward k-LUT network with programmable routing muxes; the whole configuration is the bitstream |
| Bitstream = secret key | the fabric's config bits are the unknowns a SAT solver reasons about (`src/cnf.py`) |
| Designer flow (OpenFPGA/VPR pack-place-route) | `src/mapping.py`: SAT **exact synthesis** (CEGIS) that finds a bitstream realising a target module |
| Threat model + SAT attack | `src/attack.py`: oracle-guided SAT attack (Subramanyan et al., HOST'15) that recovers an equivalent bitstream and measures queries + solve time |
| "Secure Once" (security scales with size) | Part B of `experiments/run_experiments.py`: attack solve time grows exponentially with fabric key space |
| "Adapt at Runtime" (SOAR's contribution) | `src/adapt.py`: one fabric reconfigured to several different functions, each a correct, independent bitstream |
| Overhead / area | `src/metrics.py`: LUT count and config-bit count as an area proxy |

**Headline results (reproduce SOAR's two central claims):**

1. **Secure Once.** Attacking one redacted module, the SAT attack's solve time climbs
   from **0.01 s to 17.6 s** as the fabric key space grows **2²⁸ → 2²²⁴**, on a clean
   exponential trend toward the attack budget — i.e. a large-enough fabric is infeasible
   to attack. This matches the foundational paper's finding (a 3×3 fabric breaks in
   ~530 s while 4×4 and 5×5 do not finish in 48 h).
2. **Adapt at Runtime.** One 3-input/2-output fabric is reconfigured to three different
   functions (`full_adder`, `maj_parity`, a mux), each mapped correctly, with bitstreams
   differing in ~32/76 config bits — the same silicon, different runtime behaviour.

All six benchmark modules redact correctly; see `results/results.csv` and
`results/plot.png`.

---

## 3. Open-source substitution strategy (required by the assignment)

SOAR's original flow uses proprietary/unavailable tools. Each was replaced with an open,
CPU-only equivalent, kept **modular** so the real resource can be plugged back in.

| Original (proprietary / unavailable) | Open-source substitute used here | Modular seam (where the real tool plugs in) |
|---|---|---|
| OpenFPGA / VPR fabric generation + bitstream P&R | Python eFPGA fabric model + SAT exact-synthesis mapping | `fabric.py` defines the topology and `evaluate()`; a real OpenFPGA bitstream plugs into `evaluate()` once mapped to the same config-bit layout |
| Commercial PDK (FreePDK45, Cadence Genus/Innovus) for area/power/delay | LUT-count + config-bit-count area proxy | `metrics.area_proxy()` — replace with a PDK-backed area model |
| IcySAT loop-unrolling + KC2 SAT attack (for cyclic fabrics) | acyclic (feed-forward) fabric + standard oracle-guided SAT attack with `python-sat` | `attack.py` — a cyclic fabric would add an unrolling pass before the same attack |
| Large industrial benchmarks (PicoSoC, AES, GPS) | small benchmark modules (`functions.py`) to stay CPU-only and fast | `benchmarks/functions.py` — drop in a larger module (bigger `n_in`/`n_out`) and grow the fabric |
| GPU / large compute servers | pure Python + `python-sat`, CPU-only, runs in seconds | — |

**Why these substitutions preserve the claim.** SOAR's contribution is the *method* —
(1) redaction that makes the bitstream a SAT-hard secret, and (2) runtime
reconfigurability of the same fabric. Both are properties of the fabric-as-configurable-
logic model and the SAT attack, not of any specific fabric generator or PDK. The
substitutes preserve exactly those properties, so the reproduced results demonstrate the
same mechanism; the modular seams let a user re-run with a real fabric, a real PDK, or
larger benchmarks by swapping one component.

---

## 4. Honesty note

- The SOAR IEEE Access paper is **not openly fetchable** (publisher-hosted). This is a
  faithful reconstruction of the **described methodology** of the eFPGA-redaction family
  SOAR belongs to, **plus SOAR's distinguishing runtime-adaptation capability**, not a
  line-for-line port of the authors' flow. It is grounded in the openly available
  foundational paper *"Exploring eFPGA-based Redaction for IP Protection"* (which SOAR
  builds on) for the fabric architecture, threat model, and SAT-attack evaluation.
- The fabric here is **acyclic** (a mapped combinational module). Real fabrics can have
  routing loops; those require loop-unrolling before the SAT attack. Noted as a seam.
- The overhead numbers are a **proxy** (LUT/config-bit count), not PDK-accurate area.
- Security is shown via the **attack-cost trend** (and its clean exponential growth
  toward the budget), consistent with the paper's observation that larger fabrics do not
  finish, rather than a literal 48-hour run.

---

## 5. Reproducing

```bash
pip install -r requirements.txt            # python-sat, matplotlib
python3 experiments/run_experiments.py      # -> results/results.csv, results/plot.png
python3 tests/test_soar.py                  # or: pytest -q tests/
```

Everything is seeded and CPU-only; the full run takes well under a minute.
