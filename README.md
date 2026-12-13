<p align="center">
  <img src="assets/soar_dev.gif" alt="SOAR — eFPGA-based hardware redaction: Secure Once, Adapt at Runtime" width="100%"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/paper-SOAR%20(IEEE%20Access%202025)-b31b1b" alt="paper"/>
  <img src="https://img.shields.io/badge/topic-eFPGA%20Redaction-6f42c1" alt="topic"/>
  <img src="https://img.shields.io/badge/workflow-LockForge%20coder%2Bjudge-1a73e8" alt="workflow"/>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab" alt="python"/>
  <img src="https://img.shields.io/badge/compute-CPU--only-0a7f3f" alt="cpu only"/>
  <img src="https://img.shields.io/badge/tests-6%2F6%20passing-0a7f3f" alt="tests"/>
</p>

# SOAR Reproduction — Secure Once, Adapt at Runtime (eFPGA Redaction)

**Agent-Based Paper Reproduction · GenAI-Based Chip Design (ECE-GY 9941)**
Sruthi Raghavan (sr7892)

Reproduction of the core methodology of:

> **"SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction for IP Protection"**
> IEEE Access, 2025 (Hardware-Redaction sheet, paper #10 — coarse-grain / eFPGA-based)

A pure-Python, CPU-only implementation produced with the **LockForge two-agent workflow**
(LLM-A coder + LLM-B judge). It models an **eFPGA fabric whose bitstream is the secret
key**, maps sensitive modules onto it (redaction), evaluates security with an
**oracle-guided SAT attack**, and demonstrates SOAR's signature feature: the same
fabricated fabric **reconfigured at runtime** to new functions.

---

## The idea in one picture

```
Hardware redaction hides a sensitive block by replacing it with a blank,
reconfigurable eFPGA fabric. The function only exists once you load the bitstream.

   untrusted foundry / reverse engineer         legitimate owner (has the bitstream)
   ────────────────────────────────────         ───────────────────────────────────
        sees a BLANK fabric                           loads bitstream  ┌──────────┐
        ┌──────────────────┐                          ───────────────▶ │ secret   │
        │ ? ? ?  LUTs  ? ?  │   bitstream = secret                     │ function │
        │ ? ?  routing  ? ? │   (a very large key)                     └──────────┘
        └──────────────────┘
        cannot recover the function          SECURE ONCE  ·  ADAPT AT RUNTIME
        (SAT attack blows up with size)      reload a different bitstream → new function
```

---

## What the paper does (and what we reproduce)

| Element | Our reproduction |
|---|---|
| **eFPGA fabric** (CLBs, LUTs, programmable routing) | `src/fabric.py` — feed-forward k-LUT network; all routing selects + truth tables = the bitstream |
| **Bitstream = secret key** | the config bits are the unknowns a SAT solver reasons about (`src/cnf.py`) |
| **Designer flow** (OpenFPGA/VPR map + P&R) | `src/mapping.py` — SAT **exact synthesis** (CEGIS) finds a bitstream realising the module |
| **Security: threat model + SAT attack** | `src/attack.py` — oracle-guided SAT attack (Subramanyan, HOST'15); recovers an equivalent bitstream, measures queries + time |
| **"Secure Once"** | attack cost **explodes** with fabric size (Part B) |
| **"Adapt at Runtime"** (SOAR's contribution) | `src/adapt.py` — one fabric reconfigured to several correct functions |
| **Compute** | pure Python + `python-sat`, CPU-only, runs in under a minute |

> **Honesty note.** The SOAR IEEE Access paper is not openly fetchable, so this is a
> faithful reconstruction of the **described methodology** of the eFPGA-redaction family
> SOAR belongs to, **plus SOAR's runtime-adaptation capability** — grounded in the openly
> available foundational paper *"Exploring eFPGA-based Redaction for IP Protection."* Not
> a line-for-line port. See `docs/reproduction_notes.md`.

---

## Key results

**1. Secure Once — attack cost explodes with fabric size.** Attacking the same redacted
module on fabrics of growing size:

| Fabric | key space | SAT attack | solve time | recovered? |
|---|---|---|---|---|
| `[2]`        | 2²⁸  | broken | **0.01 s** | ✓ equivalent |
| `[3,2]`      | 2⁷⁶  | broken | **0.13 s** | ✓ equivalent |
| `[3,3,2]`    | 2¹³³ | broken | **0.87 s** | ✓ equivalent |
| `[4,3,2]`    | 2¹⁴⁷ | broken | **1.40 s** | ✓ equivalent |
| `[4,4,3,2]`  | 2²²⁴ | broken | **17.63 s** | ✓ equivalent |

A clean exponential climb toward the attack budget — a large-enough fabric is infeasible
to attack. This matches the foundational paper (a 3×3 fabric breaks in ~530 s; 4×4 and
5×5 do not finish in 48 h). See `results/plot.png`.

**2. Adapt at Runtime — one fabric, many functions.** A single 3-in/2-out fabric is
reconfigured to three different functions (`full_adder`, `maj_parity`, a mux), each mapped
correctly, with bitstreams differing in **~32/76 config bits** — same silicon, different
runtime behaviour.

**3. Redaction works for every benchmark.** All six modules (`full_adder`, `maj_parity`,
`mux21`, `cmp2`, `mult2`, AES `sbox_slice`) map correctly onto their fabric.

**Tests: 6/6 passing. LockForge judge score: 9/10, T/F 10/10** (`ai/agent_log.md`).

---

## Repository layout

```
.
├── README.md
├── requirements.txt
├── src/
│   ├── fabric.py        # the eFPGA fabric model (LUTs + programmable routing)
│   ├── cnf.py           # CNF encoding of the fabric (config bits = key)
│   ├── mapping.py       # designer exact-synthesis mapping (redaction) via SAT/CEGIS
│   ├── attack.py        # oracle-guided SAT attack (security evaluation)
│   ├── adapt.py         # runtime adaptation: one fabric -> many functions (SOAR)
│   └── metrics.py       # key space, area proxy, correctness
├── benchmarks/
│   └── functions.py     # small sensitive modules to redact
├── experiments/
│   └── run_experiments.py  # redaction + security scaling + adaptation -> results/
├── results/
│   ├── results.csv
│   └── plot.png
├── tests/
│   └── test_soar.py     # 6 tests (pytest or direct)
├── docs/
│   └── reproduction_notes.md   # method mapping + open-source substitution strategy
└── ai/
    └── agent_log.md     # LockForge coder + judge log, T/F checklist, scores
```

## How to run

```bash
pip install -r requirements.txt            # python-sat, matplotlib
python3 experiments/run_experiments.py      # -> results/results.csv, results/plot.png
python3 tests/test_soar.py                  # or: pytest -q tests/
```

CPU-only, seeded, and the whole thing runs in under a minute:

<p align="center">
  <img src="assets/soar_demo.gif" alt="SOAR tests passing and experiments running (security scaling + runtime adaptation)" width="94%"/>
</p>

## Minimal API example

```python
import sys; sys.path.insert(0, "src"); sys.path.insert(0, "benchmarks")
from fabric import Fabric
from mapping import solve_mapping
from attack import sat_attack
import functions as F

n_in, n_out, fn = F.get("full_adder")
fab = Fabric(n_in, n_out, [3, 2], k=3)          # an eFPGA fabric (key space 2^76)

bits, iters, status = solve_mapping(fab, fn)     # designer: redact the module
print("redacted:", status, "| key space 2^%d" % fab.bitstream_len())

res = sat_attack(fab, fn, time_budget=30)        # attacker: try to recover the bitstream
print("attack:", res["status"], "queries", res["queries"], "equiv", res["equivalent"])
```

## Open-source substitution strategy

Full table in `docs/reproduction_notes.md`. In short:

- **OpenFPGA / VPR** → Python fabric model + SAT exact-synthesis mapping (`fabric.py`, `mapping.py`).
- **Commercial PDK (area/power)** → LUT/config-bit area proxy (`metrics.area_proxy`).
- **IcySAT/KC2 cyclic-fabric attack** → acyclic fabric + standard oracle-guided SAT attack (`attack.py`).
- **Industrial benchmarks** → small modules (`functions.py`); drop in larger ones and grow the fabric.

Every seam is modular, so the real tool/data plugs back in without touching the rest.

## Dependencies

- Python 3.9+
- [`python-sat`](https://pysathq.github.io/) (Glucose3 solver)
- `matplotlib` (plot only)

---

*No API keys or credentials are stored in this repository.*
