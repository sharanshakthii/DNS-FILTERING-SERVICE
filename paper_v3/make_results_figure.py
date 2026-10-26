"""Fig. 5 of the v3/v4 paper: the two result charts as one full-width
figure with panels (a) and (b). Reads the same result files as
paper_v2/make_figures.py (fig3/fig4 there), so the numbers are unchanged.

(a) threshold sensitivity on the synthetic set (experiments/results/sweep.csv)
(b) DGA fire rate by label count, v1 vs v2 (real_eval*.json)
"""
import csv
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(os.path.dirname(HERE), "experiments", "results")
OUT = os.path.join(HERE, "figures", "fig5_results_panels.png")

plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "DejaVu Serif"]
INK = "#111111"


def style(ax):
    ax.tick_params(labelsize=6.5, length=2.5, width=0.6)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_linewidth(0.6)
    ax.grid(axis="y", color="#dddddd", linewidth=0.5)
    ax.set_axisbelow(True)


fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 1.95), dpi=400)

# (a) threshold sweep
rows = [r for r in csv.DictReader(open(os.path.join(RES, "sweep.csv")))
        if r["sweep"] == "threshold"]
flag = [float(r["flag_at"]) for r in rows]
block = [float(r["block_at"]) for r in rows]
prec = [float(r["precision"]) for r in rows]
rec = [float(r["recall"]) for r in rows]
f1 = [float(r["f1"]) for r in rows]
ax1.plot(flag, prec, "-o", color="#111111", lw=1.3, ms=3.8, label="Precision")
ax1.plot(flag, rec, "--s", color="#444444", lw=1.3, ms=3.8, label="Recall")
ax1.plot(flag, f1, ":^", color="#777777", lw=1.5, ms=4.2, label="F1")
d = flag.index(0.5)
ax1.plot([0.5], [rec[d]], "o", ms=10, mfc="none", mec=INK, mew=0.9)
ax1.annotate("default\n(0.50, 0.80)", xy=(0.5, rec[d] + 0.02),
             xytext=(0.535, 0.32), fontsize=6.3, ha="left",
             arrowprops=dict(arrowstyle="-", lw=0.6, color=INK))
ax1.set_xticks(flag)
ax1.set_xticklabels([f"{a:.2f}/{b:.2f}" for a, b in zip(flag, block)],
                    fontsize=6.2)
ax1.set_xlabel("Threshold pair (flag_at / block_at)", fontsize=7)
ax1.set_ylabel("Metric value", fontsize=7)
ax1.set_ylim(-0.04, 1.1)
style(ax1)
ax1.legend(fontsize=6.3, frameon=False, loc="lower left",
           bbox_to_anchor=(0.0, 0.02))

# (b) DGA by label count
v1 = json.load(open(os.path.join(RES, "real_eval.json")))["dga_by_label_count"]
v2 = json.load(open(os.path.join(RES, "real_eval_dga_v2.json")))["dga_by_label_count"]
groups = [("Malicious, 2 labels", "malicious_two_labels"),
          ("Malicious, 3+", "malicious_three_plus_labels"),
          ("Benign, 2 labels", "benign_two_labels"),
          ("Benign, 3+", "benign_three_plus_labels")]
a = [100 * v1[k]["fire_rate"] for _, k in groups]
b = [100 * v2[k]["fire_rate"] for _, k in groups]
xs = range(len(groups))
bw = 0.36
r1 = ax2.bar([x - bw / 2 - 0.01 for x in xs], a, bw, color="#444444",
             edgecolor="white", linewidth=0.8, label="v1 (with label_count)")
r2 = ax2.bar([x + bw / 2 + 0.01 for x in xs], b, bw, color="#bbbbbb",
             edgecolor="#333333", linewidth=0.6, hatch="////",
             label="v2 (no label_count, PSL)")
for rects in (r1, r2):
    for r in rects:
        h = r.get_height()
        ax2.text(r.get_x() + r.get_width() / 2, h + 1.5, f"{h:.1f}",
                 ha="center", va="bottom", fontsize=5.6)
ax2.set_xticks(list(xs))
ax2.set_xticklabels([g for g, _ in groups], fontsize=6.2)
ax2.set_ylabel("Rows scored ≥ 0.5 (%)", fontsize=7)
ax2.set_ylim(0, 118)
style(ax2)
ax2.legend(fontsize=6.2, frameon=False, loc="upper center",
           bbox_to_anchor=(0.5, 1.13), ncol=2, handlelength=1.6)

fig.tight_layout(pad=0.3, w_pad=2.0, rect=(0, 0.07, 1, 1))
for ax, lab in ((ax1, "(a)"), (ax2, "(b)")):
    box = ax.get_position()
    fig.text(box.x0 + box.width / 2, 0.012, lab, ha="center", va="bottom",
             fontsize=8)
fig.savefig(OUT)
print("saved", OUT)
