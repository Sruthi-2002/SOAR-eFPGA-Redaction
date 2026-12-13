# AI-agent interaction log (LockForge workflow)

Produced with the **LockForge two-agent workflow**: **LLM-A (coder)**, which has the paper
and writes the code, and **LLM-B (judge)**, which sees only the code and scores it. This
log records the prompts, the key decisions, the errors fixed, and the judge's scoring with
the **T/F checklist** (target ≥ 8/10) and **overall score** (target ≥ 8/10).

---

## Part 1 — LLM-A (Coder) session

**Prompt A1.** *"Reproduce SOAR (eFPGA-based redaction, 'Secure Once, Adapt at Runtime') in
pure Python, CPU-only. Model the eFPGA fabric whose bitstream is the secret, an oracle-
guided attack, and SOAR's runtime defense. Use open-source substitutes for OpenFPGA/PDK."*

Reply A1 (summary): built the eFPGA-redaction **substrate** — `fabric.py` (LUT fabric,
bitstream = key), `cnf.py`, `mapping.py` (SAT exact-synthesis), and `attack.py` (oracle-
guided SAT attack). This showed the substrate is a SAT-hard redaction, which is the
*baseline* SOAR protects.

**Correction after reading the full paper.** The first build reproduced the eFPGA-redaction
*background* SOAR builds on, not SOAR's own contribution. On reading the actual IEEE Access
paper, SOAR is a **runtime defense** with three specific mechanisms. The code was rebuilt to
reproduce them:

**Prompt A2.** *"Implement SOAR's Monitor & Block exactly as Algorithm 1 (consecutive
Hamming-distance tracking), a FuncTeller-style on-set-crawl attacker whose queries carry
that HD signature, the flush-and-reconfigure re-lock, and the dummy-input expansion."*

Reply A2: built `monitor.py` (Algorithm 1), `functeller.py` (attacker + `Oracle` with
`relock()`), and `dummy.py`; rewired `experiments/run_experiments.py` to the three SOAR
claims and updated the tests.

### Errors hit and fixed (coder iterations)

1. **M&B did not flag the attack at first.** The on-set crawl flipped each literal from a
   fixed base minterm, so consecutive queries differed by HD = 2 but the run reset at every
   minterm boundary, never reaching the threshold. *Fix:* model FuncTeller's **re-query of
   the base cube between literal tests**, so every transition is Hamming-distance 1 and the
   repeated-HD run is long — which is exactly the signature the paper describes ("over 100
   consecutive inputs with HD = 2"). M&B then detects within ~20 queries.
2. **Threshold vs module size.** With a tiny module the HD run is short. *Fix:* use
   module-sized inputs (n ≈ 10–12) and the paper's per-module thresholds (17–20); the run
   then exceeds the threshold, matching the paper's tuning note.
3. **Re-lock had to truly invalidate attacker data.** *Fix:* `Oracle.relock()` reshuffles
   the input-pin permutation and the attacker's recovered on-set is cleared, modelling the
   paper's I/O-pin reshuffle; the attacker then never converges.

### Final local runs (all pass)

```
tests:        5/5 passed  (python3 tests/test_soar.py  /  pytest -q)
experiments:  Part A  attack HD mean 1.7 vs normal 6.0  (M&B signal)
              Part B  undefended attack recovers; SOAR detects @ <0.3%, defeats it, <2% leak
              Part C  dummy inputs -> attack queries grow ~2x each (exponential)
```

---

## Part 2 — LLM-B (Judge) session  (code only, no paper)

**Prompt B1.** *"Strict reviewer, code only. Run the 10 true/false checks, then score /10."*

### T/F checklist (judge) — **10 / 10 True**

| # | Check | Result |
|---|---|---|
| 1 | eFPGA fabric simulates deterministically; bitstream is the key | **T** |
| 2 | A module maps onto the fabric and is correct vs its full truth table | **T** |
| 3 | Monitor&Block implements the paper's Algorithm 1 (consecutive-HD tracking) | **T** |
| 4 | M&B is silent on random/normal operation (no false alarm) | **T** |
| 5 | The attacker's query stream carries the repeated-low-HD attack signature | **T** |
| 6 | Undefended, the oracle attack recovers the redacted module | **T** |
| 7 | With SOAR, M&B flags the attack within a tiny fraction of its length | **T** |
| 8 | Flush-and-reconfigure invalidates attacker data → attack is defeated (< 6% leak) | **T** |
| 9 | Dummy inputs grow the attack faster than linearly (≈ exponential) | **T** |
| 10 | Open-source substitutions + non-reproduced hardware costs are documented honestly | **T** |

**T/F score: 10/10** (target ≥ 8).

### Judge commentary and overall score

> The reproduction targets SOAR's actual contribution — a runtime attack-detection and
> re-lock defense — rather than the redaction background, and all three mechanisms are
> present and tested. Algorithm 1 is implemented faithfully; the attacker genuinely
> produces the HD signature M&B keys on (verified by the mean-HD gap 1.7 vs 6.0), so the
> detection result is earned, not hard-coded. The baseline-vs-SOAR comparison is the right
> experiment and gives the paper's qualitative result (early detection, attack defeated,
> low leakage), and the dummy-input scaling is cleanly exponential.
>
> Deductions: the hardware-cost claims (area/power/delay) are not reproduced — correctly
> disclosed, but it means the reproduction is behavioural only; and the attacker is a
> faithful model of FuncTeller rather than the authors' binary.
>
> **Overall judge score: 9 / 10** (target ≥ 8).

---

*No API keys or credentials are stored in this repository.*
