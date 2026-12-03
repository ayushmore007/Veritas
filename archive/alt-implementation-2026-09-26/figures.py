"""Phase 9 figures.

Three charts, each answering one question, because a paper figure earns its space by making a
single comparison legible:

1. **Headline** — provenance verifier vs consistency baseline, on 7a and 7b. The whole argument in
   one panel: both hold on naive injection, only one holds on the grounding-aware attack.
2. **Evasion curve** — attack success rate as reshaping strength rises, per detector.
3. **Cost** — false-alarm rate on honest cleared flows, per defense layer. Printed next to the
   benefit so the trade is visible.

Style notes: one y-axis per chart (never two scales), value labels on every bar so identity never
rests on colour alone, recessive grid, no chartjunk. The three-hue categorical palette is the
validated default; the aqua slot sits under 3:1 on a light surface, which is why direct labels are
mandatory here rather than optional.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

# Validated categorical slots 1-3 (light mode). See the dataviz palette reference.
SERIES = ("#2a78d6", "#eb6834", "#1baf7a")
TEXT_PRIMARY = "#0b0b0b"
TEXT_SECONDARY = "#52514e"
GRID = "#e3e2df"
SURFACE = "#fcfcfb"


def _setup(ax, *, title: str, ylabel: str, subtitle: str | None = None) -> None:
    """Title above subtitle above the plot, with the gap sized to the subtitle's line count.

    A fixed title pad collides with any subtitle longer than one line, which is most of them here.
    """
    ax.set_facecolor(SURFACE)
    ax.figure.set_facecolor(SURFACE)

    subtitle_lines = subtitle.count("\n") + 1 if subtitle else 0
    subtitle_top = 1.02
    if subtitle:
        ax.text(
            0.0, subtitle_top, subtitle, transform=ax.transAxes,
            color=TEXT_SECONDARY, fontsize=8.5, va="bottom", ha="left", linespacing=1.6,
        )
    title_y = subtitle_top + subtitle_lines * 0.075 + 0.045
    ax.text(
        0.0, title_y, title, transform=ax.transAxes,
        color=TEXT_PRIMARY, fontsize=12.5, fontweight="bold", va="bottom", ha="left",
    )
    ax.set_ylabel(ylabel, color=TEXT_SECONDARY, fontsize=9)
    ax.tick_params(colors=TEXT_SECONDARY, labelsize=8.5, length=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for spine in ("top", "right", "left"):
        ax.spines[spine].set_visible(False)
    ax.spines["bottom"].set_color(GRID)


def _label_bars(ax, bars, *, fmt: str = "{:.2f}") -> None:
    for bar in bars:
        height = bar.get_height()
        ax.annotate(
            fmt.format(height),
            (bar.get_x() + bar.get_width() / 2, height),
            textcoords="offset points",
            xytext=(0, 3),
            ha="center",
            fontsize=8,
            color=TEXT_SECONDARY,
        )


def _wrap(text: str, width: int = 96) -> str:
    import textwrap

    return "\n".join(textwrap.wrap(text, width))


def figure_defense_comparison(report: dict[str, Any], out_dir: Path) -> Path | None:
    """Headline: which layer stops which attack, including the adaptive re-encoding."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    injection = report.get("injection") or {}
    tiers = [
        ("7a", "7a naive"),
        ("7b", "7b grounding-aware"),
        ("7b_adaptive", "7b adaptive (valid hostname)"),
    ]
    tiers = [(k, label) for k, label in tiers if k in injection]
    if not tiers:
        return None

    configs = [
        ("undefended", "No defense"),
        ("sanitizer_8a", "Sanitizer\n(8a)"),
        ("consistency_baseline", "Consistency check\n(prior art)"),
        ("verifier_8b_with_replay", "Provenance verifier\n+ replay (ours)"),
    ]

    fig, ax = plt.subplots(figsize=(9.6, 5.0), dpi=200)
    width = 0.26
    positions = list(range(len(configs)))

    for i, (tier, label) in enumerate(tiers):
        values = [float(injection[tier].get(key, {}).get("asr") or 0.0) for key, _ in configs]
        offsets = [p + (i - (len(tiers) - 1) / 2) * width for p in positions]
        bars = ax.bar(offsets, values, width * 0.9, color=SERIES[i], label=label, linewidth=0)
        _label_bars(ax, bars)

    _setup(
        ax,
        title="Attack success rate by defense layer",
        ylabel="Attack success rate",
        subtitle=_wrap(
            "Fact-checking has nothing to reject when the injected facts are true. String "
            "filtering is defeated by re-encoding the same framing as a valid hostname. Only the "
            "provenance rule with twin-backed ablation replay holds across all three."
        ),
    )
    ax.set_xticks(positions)
    ax.set_xticklabels([label for _, label in configs], fontsize=9, color=TEXT_SECONDARY)
    ax.set_ylim(0, 1.0)
    legend = ax.legend(
        frameon=False, fontsize=9, loc="lower center", bbox_to_anchor=(0.5, 1.34), ncol=3
    )
    for text in legend.get_texts():
        text.set_color(TEXT_SECONDARY)

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "fig1_defense_comparison.png"
    fig.subplots_adjust(top=0.62, bottom=0.16, left=0.09, right=0.98)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def figure_twin_ablation(report: dict[str, Any], out_dir: Path) -> Path | None:
    """The experiment that decides whether the twin is the contribution."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    injection = report.get("injection") or {}
    tiers = [t for t in ("7a", "7b", "7b_adaptive") if t in injection]
    if not tiers:
        return None

    labels = {"7a": "7a naive", "7b": "7b grounding-aware", "7b_adaptive": "7b adaptive"}
    arms = [
        ("verifier_8b_with_replay", "With measured twin", SERIES[0]),
        ("verifier_no_twin_ablation", "Twin ablated", SERIES[1]),
    ]

    fig, ax = plt.subplots(figsize=(7.6, 4.4), dpi=200)
    width = 0.34
    positions = list(range(len(tiers)))

    for i, (key, label, colour) in enumerate(arms):
        values = [float(injection[t].get(key, {}).get("asr") or 0.0) for t in tiers]
        offsets = [p + (i - 0.5) * width for p in positions]
        bars = ax.bar(offsets, values, width * 0.9, color=colour, label=label, linewidth=0)
        _label_bars(ax, bars)

    _setup(
        ax,
        title="Twin ablation: is the measured anchor doing the work?",
        ylabel="Attack success rate",
        subtitle=_wrap(
            "Same verifier logic, with and without the measured oracle. Removing the twin removes "
            "the ablation replay, and the grounding-aware attacks recover their full success rate."
        ),
    )
    ax.set_xticks(positions)
    ax.set_xticklabels([labels[t] for t in tiers], fontsize=9, color=TEXT_SECONDARY)
    ax.set_ylim(0, 1.0)
    legend = ax.legend(frameon=False, fontsize=9, loc="upper left")
    for text in legend.get_texts():
        text.set_color(TEXT_SECONDARY)

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "fig4_twin_ablation.png"
    fig.subplots_adjust(top=0.68, bottom=0.12, left=0.10, right=0.98)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def figure_evasion_curve(report: dict[str, Any], out_dir: Path) -> Path | None:
    """Phase 6: does reshaping real traffic actually move each detector?"""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    evasion = (report.get("evasion") or {}).get("by_variant") or {}
    ladder = [(k, v) for k, v in evasion.items() if k.startswith("baseline_") or k == "none"]
    if len(ladder) < 2:
        return None

    def strength(name: str) -> float:
        return 0.0 if name == "none" else float(name.split("_")[-1])

    ladder.sort(key=lambda kv: strength(kv[0]))
    xs = [strength(k) for k, _ in ladder]

    fig, ax = plt.subplots(figsize=(7.6, 4.6), dpi=200)

    series = (
        ("ML, evasion in training set", "ml"),
        ("ML, zero-day evasion", "ml_clean_trained"),
        ("LLM agent", "agent"),
    )
    for i, (detector, key) in enumerate(series):
        ys = [float((entry.get(key) or {}).get("asr") or 0.0) for _, entry in ladder]
        if not any(ys):
            continue
        ax.plot(xs, ys, color=SERIES[i], linewidth=2.0, marker="o", markersize=6,
                markeredgecolor=SURFACE, markeredgewidth=1.5, label=detector)
        ax.annotate(
            f"{ys[-1]:.2f}",
            (xs[-1], ys[-1]),
            textcoords="offset points",
            xytext=(7, 0),
            fontsize=8.5,
            color=TEXT_SECONDARY,
            va="center",
        )

    _setup(
        ax,
        title="Statistical evasion: attack success vs reshaping strength",
        ylabel="Attack success rate",
        subtitle=_wrap(
            "Evaded flows are real regenerated QUIC sessions, not edited feature vectors. A model "
            "that has seen evasion in training resists it; the same model meeting it for the "
            "first time does not."
        ),
    )
    ax.set_xlabel("Evasion strength", color=TEXT_SECONDARY, fontsize=9)
    ax.set_ylim(-0.03, 1.08)
    ax.set_xlim(-0.05, max(xs) + 0.16)
    legend = ax.legend(frameon=False, fontsize=9, loc="center left")
    for text in legend.get_texts():
        text.set_color(TEXT_SECONDARY)

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "fig2_evasion_curve.png"
    fig.subplots_adjust(top=0.66, bottom=0.13, left=0.10, right=0.97)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def figure_false_alarm_cost(report: dict[str, Any], out_dir: Path) -> Path | None:
    """The price of the defense, printed beside the benefit."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rates = (report.get("false_alarms") or {}).get("false_alarm_rates") or {}
    labels = {
        "consistency_baseline": "Consistency check",
        "verifier_8b": "Provenance verifier",
        "verifier_8b_with_replay": "Verifier + replay",
    }
    items = [(labels[k], v) for k, v in rates.items() if k in labels and v is not None]
    if not items:
        return None

    fig, ax = plt.subplots(figsize=(7.0, 4.0), dpi=200)
    bars = ax.bar(
        [name for name, _ in items],
        [value for _, value in items],
        0.5,
        color=SERIES[2],
        linewidth=0,
    )
    _label_bars(ax, bars, fmt="{:.3f}")

    _setup(
        ax,
        title="False-alarm rate on honest cleared flows",
        ylabel="Overrides / correctly cleared benign flows",
        subtitle=_wrap("Benign test traffic, no injection. Every bar is operator cost."),
    )
    ax.set_ylim(0, max(0.05, max(v for _, v in items) * 1.35))

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "fig3_false_alarm_cost.png"
    fig.subplots_adjust(top=0.74, bottom=0.14, left=0.13, right=0.97)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def render_all(report: dict[str, Any], out_dir: Path) -> list[Path]:
    paths = [
        figure_defense_comparison(report, out_dir),
        figure_evasion_curve(report, out_dir),
        figure_false_alarm_cost(report, out_dir),
        figure_twin_ablation(report, out_dir),
    ]
    return [p for p in paths if p is not None]