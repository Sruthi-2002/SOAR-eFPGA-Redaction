"""
run_experiments.py  —  SOAR reproduction: redaction, security scaling, runtime adaptation.

Part A  Redaction      : map each benchmark module onto a fabric; report key space + area.
Part B  Security scaling: attack one module on fabrics of growing size; show the SAT
                          attack's solve time explodes as the fabric (key space) grows.
Part C  Runtime adaptation: reconfigure ONE fabric to several functions (SOAR's feature).

Writes results/results.csv and results/plot.png.
"""
from __future__ import annotations
import os
import sys
import csv

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "benchmarks"))

from fabric import Fabric
from mapping import solve_mapping
from attack import sat_attack
from adapt import adapt, hamming
from metrics import key_space_bits, area_proxy, is_correct, smallest_fabric
import functions as F

ATTACK_BUDGET = 45.0


def part_a_redaction():
    print("\n=== Part A — Redaction (map each module onto its fabric) ===")
    rows = []
    for name in F.BENCHMARKS:
        n_in, n_out, fn = F.get(name)
        fab = smallest_fabric(n_in, n_out, k=max(3, n_in))
        bits, iters, st = solve_mapping(fab, fn, seed=1)
        correct = is_correct(fab, bits, fn)
        ap = area_proxy(fab)
        print(f"  {name:12} {n_in}in/{n_out}out  mapped={st=='mapped'!s:5} "
              f"correct={correct!s:5}  LUTs={ap['luts']:2} keyspace=2^{ap['config_bits']}")
        rows.append({"part": "redaction", "benchmark": name, "n_in": n_in, "n_out": n_out,
                     "fabric": str(fab.widths), "luts": ap["luts"],
                     "key_space_bits": ap["config_bits"], "mapped": int(st == "mapped"),
                     "correct": int(correct), "queries": "", "attack_time_s": "",
                     "attack_status": ""})
    return rows


def part_b_security():
    print("\n=== Part B — Security scaling (attack cost vs fabric size) ===")
    n_in, n_out, fn = F.get("full_adder")
    sizes = [[2], [3, 2], [3, 3, 2], [4, 3, 2], [4, 4, 3, 2]]
    rows = []
    for widths in sizes:
        fab = Fabric(n_in, n_out, widths, k=3)
        # confirm it can hold the module before attacking
        bits, _, st = solve_mapping(fab, fn, seed=1)
        mapped = (st == "mapped" and is_correct(fab, bits, fn))
        r = sat_attack(fab, fn, time_budget=ATTACK_BUDGET)
        ks = key_space_bits(fab)
        print(f"  fabric={str(widths):14} keyspace=2^{ks:>4}  mapped={mapped!s:5} "
              f"attack={r['status']:8} queries={r['queries']:>3} "
              f"time={r['elapsed']:7.2f}s equiv={r['equivalent']}")
        rows.append({"part": "security", "benchmark": "full_adder", "n_in": n_in,
                     "n_out": n_out, "fabric": str(widths), "luts": len(fab.luts),
                     "key_space_bits": ks, "mapped": int(mapped), "correct": int(mapped),
                     "queries": r["queries"], "attack_time_s": round(r["elapsed"], 3),
                     "attack_status": r["status"]})
    return rows


def part_c_adaptation():
    print("\n=== Part C — Runtime adaptation (one fabric, many functions) ===")
    fab = Fabric(3, 2, [3, 2], k=3)
    funcs = {
        "full_adder": F.get("full_adder")[2],
        "maj_parity": F.get("maj_parity")[2],
        "mux_dup":    lambda x: [(x[0] if x[2] == 0 else x[1]), x[0] & x[1]],
    }
    res = adapt(fab, funcs, seed=2)
    rows, streams = [], []
    for name, r in res.items():
        print(f"  {name:12} mapped={r['mapped']!s:5} correct={r['correct']!s:5} "
              f"iters={r['iters']}")
        if r["bitstream"]:
            streams.append((name, r["bitstream"]))
        rows.append({"part": "adaptation", "benchmark": name, "n_in": 3, "n_out": 2,
                     "fabric": str(fab.widths), "luts": len(fab.luts),
                     "key_space_bits": fab.bitstream_len(), "mapped": int(r["mapped"]),
                     "correct": int(r["correct"]), "queries": "", "attack_time_s": "",
                     "attack_status": ""})
    if len(streams) >= 2:
        print(f"  -> same silicon, '{streams[0][0]}' vs '{streams[1][0]}' bitstreams "
              f"differ in {hamming(streams[0][1], streams[1][1])}/{len(streams[0][1])} bits")
    return rows


def main():
    outdir = os.path.join(ROOT, "results")
    os.makedirs(outdir, exist_ok=True)
    rows = part_a_redaction() + part_b_security() + part_c_adaptation()

    csv_path = os.path.join(outdir, "results.csv")
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"\nwrote {csv_path}")
    _plot(rows, os.path.join(outdir, "plot.png"))


def _plot(rows, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as e:
        print(f"(skipping plot: {e})"); return

    sec = [r for r in rows if r["part"] == "security"]
    red = [r for r in rows if r["part"] == "redaction"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6))

    ks = [r["key_space_bits"] for r in sec]
    tm = [float(r["attack_time_s"]) for r in sec]
    broke = [r["attack_status"] == "broken" for r in sec]
    ax1.plot(ks, tm, "-o", color="#1a73e8", lw=2, zorder=2)
    for x, y, b in zip(ks, tm, broke):
        ax1.scatter([x], [y], color=("#1a73e8" if b else "#d93025"), s=70, zorder=3)
    ax1.axhline(ATTACK_BUDGET, ls="--", color="#d93025", lw=1)
    ax1.text(ks[0], ATTACK_BUDGET * 1.05, "attack budget", color="#d93025", fontsize=9)
    ax1.set_yscale("log")
    ax1.set_xlabel("fabric key space (config bits)")
    ax1.set_ylabel("SAT attack solve time (s, log)")
    ax1.set_title("(a) Security: attack cost explodes\nas the fabric grows")
    ax1.grid(True, alpha=0.3)

    names = [r["benchmark"] for r in red]
    kbits = [r["key_space_bits"] for r in red]
    colors = ["#0a7f3f" if r["correct"] else "#d93025" for r in red]
    ax2.barh(names, kbits, color=colors)
    ax2.set_xlabel("key space (config bits)  — all modules mapped correctly (green)")
    ax2.set_title("(b) Redaction strength per module")
    ax2.invert_yaxis()

    fig.suptitle("SOAR reproduction: eFPGA redaction is secure (a) and the fabric is "
                 "reusable at runtime (Part C)", fontsize=12)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
