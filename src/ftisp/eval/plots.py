from pathlib import Path

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

SURFACE = "#ffffff"
INK = "#0d1117"
INK_2 = "#495366"
MUTED = "#8b95a5"
GRID = "#eceff4"
AXIS = "#dde2ea"

# Figures sit inside the deck, so they use the deck's faces.
plt.rcParams["font.family"] = ["Inter", "DejaVu Sans", "sans-serif"]
plt.rcParams["axes.titleweight"] = 600
plt.rcParams["axes.titlecolor"] = INK

# Colour follows the aggregator everywhere (figures and dashboard), never its rank.
AGG_COLORS = {
    "fedavg": "#2a78d6",
    "median": "#eb6834",
    "trimmed_mean": "#1baf7a",
    "krum": "#eda100",
    "multi_krum": "#e87ba4",
    "feature_clip": "#6f8f1e",
    # Report-only baselines that failed: drawn as context, not as a ninth and tenth hue.
    "norm_clip": MUTED,
    "collusion": MUTED,
    "flame": "#0f9fb0",
    "foolsgold": "#7c4ddb",
}
AGG_LABELS = {
    "fedavg": "FedAvg",
    "median": "Median",
    "trimmed_mean": "Trimmed mean",
    "krum": "Krum",
    "multi_krum": "Multi-Krum",
    "norm_clip": "Norm clipping",
    "flame": "FLAME",
    "foolsgold": "FoolsGold",
    "collusion": "Collusion filter",
    "feature_clip": "Feature clipping",
}
BLUE_RAMP = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]


def _style(ax) -> None:
    ax.set_facecolor(SURFACE)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(colors=MUTED, labelsize=9, length=0)
    ax.xaxis.label.set_color(INK_2)
    ax.yaxis.label.set_color(INK_2)


def _figure(ncols: int = 1, width: float = 6.4, height: float = 3.8):
    fig, axes = plt.subplots(1, ncols, figsize=(width, height), facecolor=SURFACE, squeeze=False)
    for ax in axes[0]:
        _style(ax)
    return fig, axes[0]


def _line(ax, x, y, color) -> None:
    ax.plot(x, y, color=color, linewidth=2, solid_capstyle="round", solid_joinstyle="round")
    ax.plot(x[-1], y[-1], "o", color=color, markersize=8, markeredgecolor=SURFACE,
            markeredgewidth=2, zorder=3, clip_on=False)


def _end_labels(ax, ends: list[tuple[float, str]], y_range: float) -> None:
    # Direct-label line ends only when they are far enough apart; otherwise the legend carries it.
    values = sorted(v for v, _ in ends)
    if any(b - a < 0.07 * y_range for a, b in zip(values, values[1:])):
        return
    for value, text in ends:
        ax.annotate(text, xy=(1, value), xycoords=("axes fraction", "data"), xytext=(8, 0),
                    textcoords="offset points", va="center", fontsize=9, color=INK_2)


def _pct_axis(ax) -> None:
    ax.set_ylim(-0.02, 1.02)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])


def _save(fig, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=220, bbox_inches="tight", facecolor=SURFACE)
    plt.close(fig)


def plot_attack_timeline(runs: dict[str, dict], clean: dict, path: Path) -> None:
    """Detection rate and accuracy per round, one line per aggregator, under the same attack."""
    start = next(iter(runs.values()))["config"]["attack_start_round"]
    fig, axes = _figure(ncols=3, width=15.5, height=4.2)
    panels = [
        ("detection_rate", "Attacks detected"),
        ("false_alarm_rate", "False alarms on normal traffic"),
        ("accuracy", "Overall accuracy (10 classes)"),
    ]
    for ax, (metric, title) in zip(axes, panels):
        rounds = [r["round"] for r in clean["history"]]
        ax.plot(rounds, [r[metric] for r in clean["history"]], color=AXIS, linewidth=2)
        ends = []
        for agg, res in runs.items():
            ys = [r[metric] for r in res["history"]]
            _line(ax, [r["round"] for r in res["history"]], ys, AGG_COLORS[agg])
            ends.append((ys[-1], f"{AGG_LABELS[agg]} {ys[-1]:.0%}"))
        ax.axvline(start - 0.5, color=MUTED, linewidth=1)
        ax.annotate("poisoning starts", xy=(start - 0.5, 0.0), xytext=(-5, 2),
                    textcoords="offset points", ha="right", fontsize=8, color=MUTED)
        _pct_axis(ax)
        ax.set_xlim(1, rounds[-1])
        ax.set_xlabel("Round")
        ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10)
        _end_labels(ax, ends, 1.0)

    handles = [plt.Line2D([], [], color=AXIS, linewidth=2)]
    labels = ["No attack (FedAvg)"]
    for agg in runs:
        handles.append(plt.Line2D([], [], color=AGG_COLORS[agg], linewidth=2))
        labels.append(AGG_LABELS[agg])
    fig.legend(handles, labels, loc="upper center", ncol=len(labels), frameon=False,
               fontsize=9, labelcolor=INK_2, bbox_to_anchor=(0.5, 1.06))
    fig.tight_layout(w_pad=7)
    _save(fig, path)


def plot_fraction_sweep(sweep: dict[str, list[tuple[float, float]]], assumed_f: int,
                        n_clients: int, path: Path) -> None:
    """Attacks detected (mean of the last rounds) as the share of malicious clients grows."""
    fig, (ax,) = _figure(width=7.4, height=4.2)
    ends = []
    for agg, points in sweep.items():
        xs = [p[0] for p in points]
        ys = [p[1] for p in points]
        _line(ax, xs, ys, AGG_COLORS[agg])
        ax.plot(xs[:-1], ys[:-1], "o", color=AGG_COLORS[agg], markersize=8,
                markeredgecolor=SURFACE, markeredgewidth=2, zorder=3, clip_on=False)
        ends.append((ys[-1], f"{AGG_LABELS[agg]} {ys[-1]:.0%}"))
    ax.axvline(assumed_f, color=MUTED, linewidth=1)
    ax.annotate(f"Krum's assumption:\nat most {assumed_f} of {n_clients} attackers",
                xy=(assumed_f, 0.5), xytext=(9, 0), textcoords="offset points",
                ha="left", va="center", fontsize=8, color=MUTED)
    _pct_axis(ax)
    xs = [p[0] for p in next(iter(sweep.values()))]
    ax.set_xticks(xs)
    ax.set_xticklabels([f"{x:.0%}" for x in xs])
    ax.set_xlabel("Share of organizations that are malicious")
    ax.set_title("Attacks detected vs. number of attackers", loc="left", fontsize=11,
                 color=INK, pad=10)
    _end_labels(ax, ends, 1.0)
    ax.legend([plt.Line2D([], [], color=AGG_COLORS[a], linewidth=2) for a in sweep],
              [AGG_LABELS[a] for a in sweep], frameon=False, fontsize=9, labelcolor=INK_2,
              loc="lower left")
    _save(fig, path)


def plot_partition(result: dict, path: Path) -> None:
    """Share of each organization's data that falls in each class (rows sum to 100%)."""
    counts = result["client_class_counts"]
    shares = [[c / max(sum(row), 1) for c in row] for row in counts]
    malicious = set(result["malicious"])
    fig, (ax,) = _figure(width=8.6, height=4.6)
    ax.grid(False)
    ax.spines["bottom"].set_visible(False)
    cmap = LinearSegmentedColormap.from_list("blue", BLUE_RAMP)
    im = ax.imshow(shares, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(result["classes"])))
    ax.set_xticklabels(result["classes"], rotation=35, ha="right")
    ax.set_yticks(range(len(counts)))
    ax.set_yticklabels(
        [f"Org {i + 1}{'  (malicious)' if i in malicious else ''}  ·  {sum(row):,}"
         for i, row in enumerate(counts)]
    )
    ax.tick_params(colors=INK_2)
    ax.set_title("What each organization sees (non-IID, Dirichlet α = "
                 f"{result['config']['alpha']})", loc="left", fontsize=11, color=INK, pad=10)
    bar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
    bar.outline.set_visible(False)
    bar.ax.tick_params(colors=MUTED, labelsize=8, length=0)
    bar.set_ticks([0, 0.5, 1])
    bar.set_ticklabels(["0%", "50%", "100%"])
    bar.set_label("share of the organization's flows", color=INK_2, fontsize=8)
    _save(fig, path)


def plot_mia_roc(curves: dict[str, dict], path: Path) -> None:
    """ROC of the membership-inference attack against one organization's data."""
    colors = {"No defence": AGG_COLORS["fedavg"], "DP": AGG_COLORS["krum"]}
    fig, (ax,) = _figure(width=5.6, height=4.4)
    for i, (name, result) in enumerate(curves.items()):
        curve = result.get("local") or result
        color = colors.get(name, list(AGG_COLORS.values())[i])
        ax.plot(curve["fpr"], curve["tpr"], color=color, linewidth=2,
                solid_capstyle="round", clip_on=False)
    ax.plot([0, 1], [0, 1], color=AXIS, linewidth=1)
    ax.annotate("guessing (AUC 0.5)", xy=(0.62, 0.62), xytext=(6, -10),
                textcoords="offset points", fontsize=8, color=MUTED)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.set_xticks([0, 0.5, 1])
    ax.set_yticks([0, 0.5, 1])
    ax.set_xticklabels(["0%", "50%", "100%"])
    ax.set_yticklabels(["0%", "50%", "100%"])
    ax.grid(axis="y")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title("Membership inference: one organization, 300 records, 100 epochs", loc="left", fontsize=11,
                 color=INK, pad=10)
    handles, labels = [], []
    for i, (name, result) in enumerate(curves.items()):
        color = colors.get(name, list(AGG_COLORS.values())[i])
        curve = result.get("local") or result
        handles.append(plt.Line2D([], [], color=color, linewidth=2))
        labels.append(f"{name} (AUC {curve['auc']:.2f})")
    ax.legend(handles, labels, frameon=False, fontsize=9, labelcolor=INK_2, loc="lower right")
    _save(fig, path)


def plot_mia_overfitting(result: dict, path: Path) -> None:
    """Membership leakage grows with overfitting, and DP noise flattens it."""
    fig, (ax,) = _figure(width=7.2, height=4.2)
    epochs = [p[0] for p in result["plain"]]
    aucs = [p[1] for p in result["plain"]]
    dp_aucs = [p[1] for p in result["private"]]
    ax.plot(epochs, aucs, color=AGG_COLORS["fedavg"], linewidth=2, solid_capstyle="round")
    ax.plot(epochs, aucs, "o", color=AGG_COLORS["fedavg"], markersize=8,
            markeredgecolor=SURFACE, markeredgewidth=2, zorder=3, clip_on=False)
    ax.plot(epochs, dp_aucs, color=AGG_COLORS["krum"], linewidth=2, solid_capstyle="round")
    ax.plot(epochs, dp_aucs, "o", color=AGG_COLORS["krum"], markersize=8,
            markeredgecolor=SURFACE, markeredgewidth=2, zorder=3, clip_on=False)
    ax.axhline(0.5, color=AXIS, linewidth=1)
    ax.annotate("guessing (AUC 0.5)", xy=(epochs[0], 0.5), xytext=(0, -14),
                textcoords="offset points", fontsize=8, color=MUTED)
    ax.set_ylim(0.4, 0.8)
    ax.set_yticks([0.4, 0.5, 0.6, 0.7, 0.8])
    ax.set_xlabel("Local training epochs (one organization, 300 records)")
    ax.set_ylabel("Membership inference AUC")
    ax.set_title("Leakage follows overfitting", loc="left", fontsize=11, color=INK, pad=10)
    ax.legend([plt.Line2D([], [], color=AGG_COLORS["fedavg"], linewidth=2),
               plt.Line2D([], [], color=AGG_COLORS["krum"], linewidth=2)],
              ["No defence", f"With DP noise (sigma={result['sigma']})"],
              frameon=False, fontsize=9, labelcolor=INK_2, loc="upper left")
    _save(fig, path)


def plot_privacy_tradeoff(points: list[tuple[float, float, float]], path: Path) -> None:
    """Two measures of the same knob: privacy (membership AUC) and utility (accuracy)."""
    fig, axes = _figure(ncols=2, width=11.0, height=4.0)
    sigmas = [p[0] for p in points]
    panels = [
        (axes[0], [p[1] for p in points], "Membership inference", "Privacy (lower is better)",
         AGG_COLORS["fedavg"], lambda v: f"AUC {v:.2f}"),
        (axes[1], [p[2] for p in points], "Utility", "Accuracy", AGG_COLORS["krum"],
         lambda v: f"{v:.0%}"),
    ]
    for ax, ys, title, ylabel, color, fmt in panels:
        ax.plot(sigmas, ys, color=color, linewidth=2, solid_capstyle="round")
        ax.plot(sigmas, ys, "o", color=color, markersize=8, markeredgecolor=SURFACE,
                markeredgewidth=2, zorder=3, clip_on=False)
        ax.annotate(fmt(ys[0]), xy=(sigmas[0], ys[0]), xytext=(6, 8),
                    textcoords="offset points", fontsize=9, color=INK_2)
        ax.annotate(fmt(ys[-1]), xy=(sigmas[-1], ys[-1]), xytext=(-6, 8),
                    textcoords="offset points", ha="right", fontsize=9, color=INK_2)
        ax.set_xlabel("DP noise multiplier (sigma)")
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10)
        ax.set_xticks(sigmas)
    axes[0].set_ylim(0.45, 1.0)
    axes[0].set_yticks([0.5, 0.75, 1.0])
    axes[1].set_ylim(0, 1.0)
    axes[1].set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    axes[1].set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
    fig.tight_layout(w_pad=6)
    _save(fig, path)


def plot_backdoor(runs: dict[str, dict], clean: dict, path: Path) -> None:
    """The backdoor is invisible in accuracy; only the trigger success rate exposes it."""
    start = next(iter(runs.values()))["config"]["attack_start_round"]
    fig, axes = _figure(ncols=3, width=15.5, height=4.2)
    panels = [
        ("accuracy", "Overall accuracy (unchanged)"),
        ("detection_rate", "Attacks detected (unchanged)"),
        ("backdoor_success", "Attacks carrying the trigger called Normal"),
    ]
    for ax, (metric, title) in zip(axes, panels):
        rounds = [r["round"] for r in clean["history"]]
        if metric != "backdoor_success":
            ax.plot(rounds, [r[metric] for r in clean["history"]], color=AXIS, linewidth=2)
        ends = []
        for agg, res in runs.items():
            ys = [r[metric] for r in res["history"]]
            _line(ax, [r["round"] for r in res["history"]], ys, AGG_COLORS[agg])
            ends.append((ys[-1], f"{AGG_LABELS[agg]} {ys[-1]:.0%}"))
        ax.axvline(start - 0.5, color=MUTED, linewidth=1)
        ax.annotate("backdoor planted", xy=(start - 0.5, 0.0), xytext=(-5, 2),
                    textcoords="offset points", ha="right", fontsize=8, color=MUTED)
        _pct_axis(ax)
        ax.set_xlim(1, rounds[-1])
        ax.set_xlabel("Round")
        ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10)
        _end_labels(ax, ends, 1.0)

    handles = [plt.Line2D([], [], color=AXIS, linewidth=2)]
    labels = ["No attack (FedAvg)"]
    for agg in runs:
        handles.append(plt.Line2D([], [], color=AGG_COLORS[agg], linewidth=2))
        labels.append(AGG_LABELS[agg])
    fig.legend(handles, labels, loc="upper center", ncol=len(labels), frameon=False,
               fontsize=9, labelcolor=INK_2, bbox_to_anchor=(0.5, 1.06))
    fig.tight_layout(w_pad=7)
    _save(fig, path)


def plot_dlg(results: dict[str, dict], path: Path) -> None:
    """Reconstruction fidelity by scenario: correlation with the true record (higher is worse)."""
    order = ["single record", "clipped to norm 1",
             "clipped + DP noise (sigma 0.5)", "mini-batch (32)"]
    labels = [k for k in order if k in results]
    values = [min(results[k]["distance_ratio"], 8.0) for k in labels]
    colors = [AGG_COLORS["fedavg"]] + [AGG_COLORS["krum"]] * (len(labels) - 1)

    fig, (ax,) = _figure(width=8.8, height=4.2)
    y = list(range(len(labels)))
    bars = ax.barh(y, values, height=0.5, color=colors)
    for bar, key in zip(bars, labels):
        ratio = results[key]["distance_ratio"]
        text = f"{ratio:.1f}" + ("  (off scale)" if ratio > 8 else "")
        ax.annotate(text, xy=(bar.get_width(), bar.get_y() + bar.get_height() / 2),
                    xytext=(6, 0), textcoords="offset points", va="center", fontsize=9, color=INK_2)
    ax.axvline(1.0, color=AXIS, linewidth=1)
    ax.annotate("no better than\na random record", xy=(1.0, len(labels) - 0.6), xytext=(5, 0),
                textcoords="offset points", va="center", fontsize=8, color=MUTED)
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 9.0)
    ax.set_xticks([0, 1, 2, 4, 6, 8])
    ax.grid(axis="x")
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Distance to the true record, in units of the typical spacing between records\n"
                  "(0 = exact recovery, 1 = no closer than an unrelated record)")
    ax.set_title("Gradient leakage: did the reconstruction recover a record?",
                 loc="left", fontsize=11, color=INK, pad=10)
    _save(fig, path)


def plot_sybil(concentrations: dict[str, dict], path: Path) -> None:
    """Influence concentration per scenario, against the equal-share reference.

    Two attacks that look alike from outside: weight inflation shows up as a large single share,
    while a Sybil of ordinary-sized identities does not.
    """
    labels = list(concentrations)
    shares = [concentrations[k]["largest_share"] for k in labels]
    equal = [concentrations[k]["equal_share"] for k in labels]
    fig, (ax,) = _figure(width=7.6, height=4.0)
    y = list(range(len(labels)))
    bars = ax.barh(y, shares, height=0.5, color=[AGG_COLORS["fedavg"], AGG_COLORS["krum"]])
    for bar, share, eq in zip(bars, shares, equal):
        ax.annotate(f"{share:.0%}", xy=(bar.get_width(), bar.get_y() + bar.get_height() / 2),
                    xytext=(6, 0), textcoords="offset points", va="center", fontsize=10,
                    color=INK_2)
        ax.plot([eq, eq], [bar.get_y(), bar.get_y() + bar.get_height()], color=INK, linewidth=2)
        ax.annotate("equal share", xy=(eq, bar.get_y()), xytext=(4, -13),
                    textcoords="offset points", fontsize=8, color=MUTED)
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.0)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax.grid(axis="x")
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Largest share of the federation's influence held by one party")
    ax.set_title("Two attacks that concentration measures see differently",
                 loc="left", fontsize=11, color=INK, pad=10)
    _save(fig, path)


def plot_seed_spread(
    panels: list[tuple[str, dict[str, list[float]]]],
    order: list[str],
    path: Path,
    note: str = "",
) -> None:
    """One row per aggregator, one panel per metric: every seed as a dot, the mean as a bar tick.

    Showing each seed, not just a mean, is the point. It lets a reader see at a glance whether two
    defenses actually differ or only differ on one lucky seed.
    """
    fig, axes = _figure(ncols=len(panels), width=4.6 * len(panels) + 1.2,
                        height=0.42 * len(order) + 1.3)
    ys = np.arange(len(order))[::-1]
    for ax, (title, values) in zip(axes, panels):
        ax.grid(axis="y", visible=False)
        ax.grid(axis="x", color=GRID, linewidth=0.8)
        for y, agg in zip(ys, order):
            v = np.asarray(values.get(agg, []), dtype=float)
            if not len(v):
                continue
            color = AGG_COLORS[agg]
            ax.plot([v.min(), v.max()], [y, y], color=color, linewidth=2, alpha=0.35,
                    solid_capstyle="round")
            ax.plot(v, np.full(len(v), y), "o", color=color, markersize=6,
                    markeredgecolor=SURFACE, markeredgewidth=1.5, alpha=0.9, zorder=3)
            mean = float(v.mean())
            ax.plot([mean, mean], [y - 0.28, y + 0.28], color=INK, linewidth=2.2,
                    solid_capstyle="round", zorder=4)
            spread = f" ±{v.std(ddof=1):.0%}" if len(v) > 1 else ""
            ax.annotate(f"{mean:.0%}{spread}", xy=(1, y), xycoords=("axes fraction", "data"),
                        xytext=(6, 0), textcoords="offset points", va="center", fontsize=8.5,
                        color=INK_2)
        ax.set_xlim(-0.02, 1.02)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
        ax.set_ylim(-0.6, len(order) - 0.4)
        ax.set_yticks(ys)
        ax.set_yticklabels([AGG_LABELS[a] for a in order] if ax is axes[0] else [])
        ax.tick_params(axis="y", colors=INK_2, labelsize=9.5)
        ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10)
    if note:
        fig.text(0.01, -0.02, note, fontsize=8, color=MUTED, ha="left", va="top")
    fig.tight_layout(w_pad=5.5)
    _save(fig, path)


def plot_mean_timeline(series: dict[str, list[list[float]]], start: int, title: str,
                       marker_label: str, path: Path) -> None:
    """Per-round mean over seeds, one line per aggregator, with the seed range as a light band."""
    fig, axes = _figure(width=8.6, height=4.4)
    ax = axes[0]
    ends = []
    for agg, runs in series.items():
        if not runs:
            continue
        arr = np.asarray(runs, dtype=float)
        rounds = np.arange(1, arr.shape[1] + 1)
        mean = arr.mean(axis=0)
        color = AGG_COLORS[agg]
        ax.fill_between(rounds, arr.min(axis=0), arr.max(axis=0), color=color, alpha=0.10,
                        linewidth=0)
        _line(ax, list(rounds), list(mean), color)
        ends.append((float(mean[-1]), f"{AGG_LABELS[agg]} {mean[-1]:.0%}"))
    ax.axvline(start - 0.5, color=MUTED, linewidth=1)
    ax.annotate(marker_label, xy=(start - 0.5, 1.0), xytext=(-5, -2), textcoords="offset points",
                ha="right", va="top", fontsize=8, color=MUTED)
    _pct_axis(ax)
    ax.set_xlim(1, max(len(r[0]) for r in series.values() if r))
    ax.set_xlabel("Round")
    ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10)
    _end_labels(ax, ends, 1.0)
    handles = [plt.Line2D([], [], color=AGG_COLORS[a], linewidth=2) for a in series if series[a]]
    labels = [AGG_LABELS[a] for a in series if series[a]]
    ax.legend(handles, labels, loc="upper left", bbox_to_anchor=(0.0, -0.16), ncol=len(labels),
              frameon=False, fontsize=8.5, labelcolor=INK_2, handlelength=1.6, columnspacing=1.2)
    fig.tight_layout()
    _save(fig, path)


def plot_dp_epsilon(settings: dict[str, dict], path: Path) -> None:
    """Utility and membership leakage against the formal record-level epsilon of DP-SGD.

    `settings` maps a setting name to {"eps": [...], "accuracy": [...], "auc": [...],
    "ref_accuracy": float, "ref_auc": float}. Colour follows the setting in both panels. The
    epsilon axis is logarithmic; the non-private value (epsilon = infinity) is a dashed line.
    """
    fig, axes = _figure(ncols=2, width=11.0, height=4.0)
    palette = [AGG_COLORS["fedavg"], AGG_COLORS["krum"], AGG_COLORS["trimmed_mean"]]
    handles, labels = [], []
    for i, (name, s) in enumerate(settings.items()):
        color = palette[i % len(palette)]
        for ax, key in ((axes[0], "accuracy"), (axes[1], "auc")):
            ax.plot(s["eps"], s[key], color=color, linewidth=2, solid_capstyle="round")
            ax.plot(s["eps"], s[key], "o", color=color, markersize=8, markeredgecolor=SURFACE,
                    markeredgewidth=2, zorder=3, clip_on=False)
            if s.get(f"ref_{key}") is not None:
                ax.axhline(s[f"ref_{key}"], color=color, linewidth=1.2, linestyle=(0, (4, 3)))
        handles.append(plt.Line2D([], [], color=color, linewidth=2))
        labels.append(name)
    for ax in axes:
        ax.set_xscale("log")
        ax.set_xticks([1, 2, 3, 5, 8])
        ax.set_xticklabels(["1", "2", "3", "5", "8"])
        ax.minorticks_off()
        ax.set_xlabel("Record-level epsilon (delta = 1e-5); lower is more private")
    axes[0].set_ylim(0, 1.0)
    axes[0].set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    axes[0].set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
    axes[0].set_ylabel("Test accuracy")
    axes[0].set_title("Utility under DP-SGD", loc="left", fontsize=11, color=INK, pad=10)
    axes[1].set_ylim(0.4, 0.7)
    axes[1].set_yticks([0.4, 0.5, 0.6, 0.7])
    axes[1].axhline(0.5, color=AXIS, linewidth=1)
    axes[1].set_ylabel("Membership inference AUC")
    axes[1].set_title("Membership leakage under DP-SGD", loc="left", fontsize=11, color=INK,
                      pad=10)
    handles.append(plt.Line2D([], [], color=MUTED, linewidth=1.2, linestyle=(0, (4, 3))))
    labels.append("dashed: same setting without DP")
    fig.legend(handles, labels, loc="upper center", ncol=len(labels), frameon=False, fontsize=9,
               labelcolor=INK_2, bbox_to_anchor=(0.5, 1.08))
    fig.tight_layout(w_pad=6)
    _save(fig, path)
