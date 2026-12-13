"""
run_experiments.py  —  SOAR reproduction (faithful to the IEEE Access 2025 paper).

Part A  HD signature       : the attack's query stream shows repeated low Hamming
                             distance; normal operation does not (paper Fig 7-8).
Part B  M&B + re-lock       : without SOAR a FuncTeller-style attack recovers the module;
                             with SOAR the Monitor&Block flags it early and the
                             flush-and-reconfigure defeats it (paper Table 5).
Part C  Dummy inputs        : the attack's query count grows exponentially with the number
                             of dummy inputs (paper Table 6).

Writes results/results.csv and results/plot.png.
"""
from __future__ import annotations
import os
import sys
import csv
import random

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from monitor import MonitorBlock, hamming
from functeller import Oracle, functeller_attack, bits
from dummy import dummy_scaling

# RISC-V-sub-module stand-ins: (n inputs, boolean function, M&B threshold)
MODULES = {
    "datapath":  (12, lambda x: 1 if (sum(x) % 2 == 0 and x[0] == 1) else 0, 17),
    "reg_file":  (11, lambda x: 1 if ((x[0] ^ x[3]) and (x[1] | x[4]) and x[2] == 0) else 0, 15),
    "arbiter":   (10, lambda x: 1 if (x[0] & x[1]) | (x[2] & ~x[3] & 1) else 0, 13),
}


def part_a_hd_signature():
    print("\n=== Part A — HD signature (attack vs normal operation) ===")
    n, fn, thr = MODULES["datapath"]
    # attack stream
    mon = MonitorBlock(threshold=thr)
    functeller_attack(Oracle(fn, n), monitor=mon, soar=False, seed=1,
                      max_queries=4000, true_on_set_size=10**9)  # just to collect HD
    attack_hd = mon.hd_history[:]
    # normal operation: random inputs
    rng = random.Random(2); prev = None; normal_hd = []
    for _ in range(4000):
        x = [rng.randint(0, 1) for _ in range(n)]
        normal_hd.append(0 if prev is None else hamming(x, prev)); prev = x
    import statistics as st
    print(f"  attack : mean HD={st.mean(attack_hd):.2f} std={st.pstdev(attack_hd):.2f}  "
          f"(tight, repeated)")
    print(f"  normal : mean HD={st.mean(normal_hd):.2f} std={st.pstdev(normal_hd):.2f}  "
          f"(broad, random)")
    return attack_hd, normal_hd


def part_b_detection():
    print("\n=== Part B — M&B detection + flush-and-reconfigure ===")
    rows = []
    for name, (n, fn, thr) in MODULES.items():
        tss = Oracle(fn, n).true_on_set_size()
        base = functeller_attack(Oracle(fn, n), monitor=None, soar=False, seed=1,
                                 true_on_set_size=tss)
        mon = MonitorBlock(threshold=thr)
        soar = functeller_attack(Oracle(fn, n), monitor=mon, soar=True, seed=1,
                                 true_on_set_size=tss)
        det_pct = 100.0 * (soar["flagged_at"] or base["queries"]) / base["queries"]
        print(f"  {name:9} baseline: recovered={base['recovered']!s:5} "
              f"queries={base['queries']:>7} | SOAR: defeated={not soar['recovered']!s:5} "
              f"detected@{soar['flagged_at']} ({det_pct:.2f}% in) relocks={soar['relocks']} "
              f"leak={soar['max_leak']*100:.1f}%")
        rows.append({"part": "detection", "module": name, "n": n, "threshold": thr,
                     "baseline_recovered": int(base["recovered"]),
                     "baseline_queries": base["queries"],
                     "soar_defeated": int(not soar["recovered"]),
                     "detected_at_query": soar["flagged_at"],
                     "detected_pct": round(det_pct, 3),
                     "relocks": soar["relocks"],
                     "leak_pct": round(soar["max_leak"] * 100, 2)})
    return rows


def part_c_dummy():
    print("\n=== Part C — Dummy inputs expand the attack exponentially ===")
    fn = lambda x: 1 if (x[0] ^ x[1]) and (x[2] | x[3]) else 0
    rows = dummy_scaling(fn, 4, [0, 1, 2, 3, 4], seed=1)
    prev = None
    out = []
    for r in rows:
        g = f" (x{r['queries']/prev:.1f})" if prev else ""
        print(f"  dummies={r['dummies']} n={r['n_total']} on_set={r['on_set']:4} "
              f"attack_queries={r['queries']:7}{g}")
        out.append({"part": "dummy", "module": "demo4", "dummies": r["dummies"],
                    "n_total": r["n_total"], "on_set": r["on_set"],
                    "attack_queries": r["queries"]})
        prev = r["queries"]
    return out


def main():
    outdir = os.path.join(ROOT, "results"); os.makedirs(outdir, exist_ok=True)
    attack_hd, normal_hd = part_a_hd_signature()
    rows_b = part_b_detection()
    rows_c = part_c_dummy()

    # CSV (Part B + C)
    with open(os.path.join(outdir, "results.csv"), "w", newline="") as f:
        f.write("# Part B: M&B detection + flush-and-reconfigure\n")
        w = csv.DictWriter(f, fieldnames=list(rows_b[0].keys())); w.writeheader(); w.writerows(rows_b)
        f.write("\n# Part C: dummy-input scaling\n")
        w = csv.DictWriter(f, fieldnames=list(rows_c[0].keys())); w.writeheader(); w.writerows(rows_c)
    print(f"\nwrote {os.path.join(outdir, 'results.csv')}")
    _plot(attack_hd, normal_hd, rows_b, rows_c, os.path.join(outdir, "plot.png"))


def _plot(attack_hd, normal_hd, rows_b, rows_c, path):
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt; import numpy as np
    except Exception as e:
        print(f"(skipping plot: {e})"); return
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15, 4.6))

    # (a) HD signature
    mx = max(max(attack_hd), max(normal_hd))
    bins = np.arange(0, mx + 2) - 0.5
    ax1.hist(normal_hd, bins=bins, alpha=0.6, label="normal operation", color="#0a7f3f", density=True)
    ax1.hist(attack_hd, bins=bins, alpha=0.7, label="under attack", color="#d93025", density=True)
    ax1.set_xlabel("Hamming distance between consecutive inputs")
    ax1.set_ylabel("frequency"); ax1.set_title("(a) M&B signal: attack = repeated low HD")
    ax1.legend(fontsize=9)

    # (b) detection: leakage before M&B stops the attack
    names = [r["module"] for r in rows_b]
    leak = [r["leak_pct"] for r in rows_b]
    ax2.bar(names, leak, color="#1a73e8")
    ax2.axhline(6, ls="--", color="#d93025", lw=1); ax2.text(0, 6.3, "paper: <6% leak", color="#d93025", fontsize=9)
    ax2.set_ylabel("functionality leaked before detection (%)")
    ax2.set_ylim(0, 10); ax2.set_title("(b) M&B detects early → attack defeated")

    # (c) dummy inputs exponential
    d = [r["dummies"] for r in rows_c]; qn = [r["attack_queries"] for r in rows_c]
    ax3.plot(d, qn, "-o", color="#6f42c1", lw=2)
    ax3.set_yscale("log"); ax3.set_xlabel("# dummy inputs added")
    ax3.set_ylabel("attack queries (log)"); ax3.set_title("(c) Dummy inputs: exponential attack cost")
    ax3.grid(True, alpha=0.3)

    fig.suptitle("SOAR reproduction: detect the attack (a,b) and inflate it (c) — "
                 "eFPGA redaction made resilient at runtime", fontsize=12)
    fig.tight_layout(); fig.savefig(path, dpi=130); print(f"wrote {path}")


if __name__ == "__main__":
    main()
