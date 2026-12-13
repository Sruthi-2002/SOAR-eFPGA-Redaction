<p align="center">
  <img src="assets/soar_dev.gif" alt="SOAR — eFPGA-based hardware redaction made resilient at runtime" width="100%"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/paper-SOAR%20(IEEE%20Access%202025)-b31b1b" alt="paper"/>
  <img src="https://img.shields.io/badge/topic-eFPGA%20Redaction-6f42c1" alt="topic"/>
  <img src="https://img.shields.io/badge/workflow-LockForge%20coder%2Bjudge-1a73e8" alt="workflow"/>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab" alt="python"/>
  <img src="https://img.shields.io/badge/compute-CPU--only-0a7f3f" alt="cpu only"/>
  <img src="https://img.shields.io/badge/tests-5%2F5%20passing-0a7f3f" alt="tests"/>
</p>

# SOAR Reproduction — Secure Once, Adapt at Runtime (eFPGA Redaction)

**Agent-Based Paper Reproduction · GenAI-Based Chip Design (ECE-GY 9941)**
Sruthi Raghavan (sr7892)

**🎥 Video demo:** https://drive.google.com/file/d/1HvDnMHElwVm1nSd7g00COlT9WQjFB8aD/view?usp=sharing

Reproduction of the core methodology of:

> **"SOAR: Secure Once, Adapt at Runtime With eFPGA-Based Redaction for IP Protection"**
> Voktho Das, Kimia Azar, Hadi Kamali — University of Central Florida — IEEE Access, 2025
> (Hardware-Redaction sheet, paper #10 — coarse-grain / eFPGA-based)

A pure-Python, CPU-only reproduction produced with the **LockForge two-agent workflow**
(LLM-A coder + LLM-B judge). Plain eFPGA redaction hides a module in a reconfigurable
fabric, but oracle-guided attacks (e.g. **FuncTeller**) can still recover the secret
bitstream through input/output queries. **SOAR turns redaction into a *runtime defense*
with three mechanisms**, and this repo reproduces all three and shows them defeating the
attack.

---

## SOAR in one picture

```
 Oracle-guided attacker                SOAR-protected eFPGA
 ──────────────────────                ─────────────────────────────────────────────
 flips one literal at a time   ─────▶  ① MONITOR & BLOCK  watches the input pins:
 (queries with repeated low HD)        the repeated low Hamming distance = attack!
                                               │ detected within <1% of the attack
                                               ▼
                                       ② FLUSH & RECONFIGURE  load a new bitstream,
                                          reshuffle the I/O pins  →  everything the
                                          attacker learned is now invalid. Restart.
                                               │
                                       ③ DUMMY INPUTS  expand the search space ~2^d,
                                          so the attack is exponentially harder too.
                                       ─────────────────────────────────────────────
                                       Result: the attack never converges.
```

---

## What the paper does (and what we reproduce)

| SOAR element | Our reproduction |
|---|---|
| **eFPGA redaction substrate** (fabric, bitstream = secret key) | `src/fabric.py`, `src/mapping.py` — module mapped onto a LUT fabric; the bitstream is the key |
| **Baseline threat** (oracle-guided recovery) | `src/attack.py` (SAT) and `src/functeller.py` (FuncTeller-style on-set crawl) |
| **① Monitor & Block** (Algorithm 1: consecutive-HD tracking) | `src/monitor.py` — exact reproduction of the paper's Algorithm 1 |
| **② Flush-and-reconfigure** ("re-lock") | `src/functeller.py` — on detection, reshuffle the I/O pin map; attacker data invalidated |
| **③ Dummy inputs / logic** | `src/dummy.py` — unused pads become don't-care inputs; search space blows up |
| **Watchdog** (FSM protecting M&B) | modelled as M&B's tamper-reset hook; see `docs/reproduction_notes.md` |

> **Scope / honesty note.** This reproduces SOAR's **security algorithms and their effect**
> (M&B detection, re-lock, dummy-input expansion) at the behavioural level in Python. The
> paper's **hardware** numbers (area/power/delay from OpenFPGA + Cadence Genus on a 17×17
> fabric) are not reproduced — those need the proprietary PDK/EDA flow, for which the open
> substitutes are documented in `docs/reproduction_notes.md`.

---

## Key results (reproduce the paper's three claims)

**① Monitor & Block detects the attack almost immediately and defeats it** (paper Table 5:
detected within the first 20% of execution, < 6% functionality leaked):

| Module | baseline attack | **SOAR** | detected at | leaked | defeated? |
|---|---|---|---|---|---|
| datapath | recovers in **195,796** queries | re-locks ×6 | **query 22 (0.01%)** | **0.1%** | ✅ |
| reg_file | recovers in **8,480** queries | re-locks ×6 | **query 23 (0.27%)** | **1.8%** | ✅ |
| arbiter  | recovers in **8,961** queries | re-locks ×6 | **query 16 (0.18%)** | **1.8%** | ✅ |

**② The attack has a Hamming-distance signature** (paper Fig 7–8): under attack the mean HD
between consecutive inputs is **1.7** (tight, repeated); in normal operation it is **6.0**
(broad, random). That gap is exactly what M&B keys on.

**③ Dummy inputs inflate the attack exponentially** (paper Table 6): the FuncTeller query
count grows ~2× per dummy input added (70 → 1,542 for 0 → 4 dummies).

See `results/plot.png` (three panels) and `results/results.csv`. **Tests: 5/5 passing.**
**LockForge judge score: 9/10, T/F 10/10** (`ai/agent_log.md`).

---

## Repository layout

```
.
├── README.md
├── requirements.txt
├── src/
│   ├── fabric.py      # eFPGA redaction substrate: LUT fabric (bitstream = key)
│   ├── cnf.py         # CNF encoding of the fabric
│   ├── mapping.py     # map a module onto the fabric (SAT exact synthesis)
│   ├── attack.py      # oracle-guided SAT attack on the substrate (baseline threat)
│   ├── monitor.py     # ① SOAR Monitor&Block — Algorithm 1 (consecutive-HD tracking)
│   ├── functeller.py  # FuncTeller-style attacker + ② flush-and-reconfigure defense
│   ├── dummy.py       # ③ SOAR dummy-input obfuscation
│   └── metrics.py     # key space, area proxy, correctness
├── benchmarks/
│   └── functions.py   # small modules to redact / attack
├── experiments/
│   └── run_experiments.py  # HD signature + M&B detection + dummy scaling -> results/
├── results/
│   ├── results.csv
│   └── plot.png
├── tests/
│   └── test_soar.py   # 5 tests (pytest or direct)
├── docs/
│   └── reproduction_notes.md   # method mapping + open-source substitution strategy
└── ai/
    └── agent_log.md   # LockForge coder + judge log, T/F checklist, scores
```

## How to run

```bash
pip install -r requirements.txt            # python-sat, matplotlib
python3 experiments/run_experiments.py      # -> results/results.csv, results/plot.png
python3 tests/test_soar.py                  # or: pytest -q tests/
```

CPU-only, seeded, runs in well under a minute:

<p align="center">
  <img src="assets/soar_demo.gif" alt="SOAR tests passing and the M&B defense defeating the attack" width="94%"/>
</p>

## Minimal API example

```python
import sys; sys.path.insert(0, "src")
from monitor import MonitorBlock
from functeller import Oracle, functeller_attack

fn = lambda x: 1 if (sum(x) % 2 == 0 and x[0] == 1) else 0     # a redacted module
tss = Oracle(fn, 12).true_on_set_size()

# undefended eFPGA redaction: the oracle attack recovers it
base = functeller_attack(Oracle(fn, 12), true_on_set_size=tss)
print("undefended:", base["recovered"], base["queries"], "queries")

# with SOAR: Monitor&Block detects it and flush-and-reconfigure defeats it
mon = MonitorBlock(threshold=17)
soar = functeller_attack(Oracle(fn, 12), monitor=mon, soar=True, true_on_set_size=tss)
print("with SOAR:", "defeated" if not soar["recovered"] else "broken",
      "| detected @query", mon.flagged_at, "| leak", f"{soar['max_leak']*100:.1f}%")
```

## Open-source substitution strategy

Full table in `docs/reproduction_notes.md`. In short:

- **OpenFPGA / VPR** (fabric + bitstream) → Python LUT fabric + SAT mapping (`fabric.py`, `mapping.py`).
- **Vitis HLS M&B / FSM watchdog** → Python `MonitorBlock` implementing the paper's Algorithm 1.
- **FuncTeller attack binary** → a faithful on-set-crawl attacker with the same HD signature (`functeller.py`).
- **Cadence Genus / Skywater PDK** (area/power) → not reproduced (needs the proprietary flow); the LUT/config-bit count is kept as an overhead proxy.

Every seam is modular, so the real tool/data plugs back in without touching the rest.

## Dependencies

- Python 3.9+ · [`python-sat`](https://pysathq.github.io/) (substrate SAT) · `matplotlib` (plot only)

---

*No API keys or credentials are stored in this repository.*
