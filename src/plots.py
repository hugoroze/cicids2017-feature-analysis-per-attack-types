"""Render the study figures from summary CSVs, without training a model."""

import argparse
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

from .scoring import METHODS

INK = "#102d46"
MUTED = "#496378"
TEAL = "#00766f"
SCALE = LinearSegmentedColormap.from_list(
    "overlap", ["#f3f7fa", "#b6e4df", "#46b5ac", "#0c797c", "#144261", "#102d46"]
)
TITLES = ["Random forest", "Permutation", "ANOVA F", "Mutual information"]


def short(label: str) -> str:
    return label.replace("Web Attack - ", "Web ")


def canvas(width: float, height: float, title: str, subtitle: str):
    fig, ax = plt.subplots(figsize=(width, height))
    fig.text(0.035, 1 - 0.47 / height, title, size=19, weight="bold", color=INK)
    fig.text(0.035, 1 - 0.81 / height, subtitle, size=11, color=MUTED)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(length=0, colors=INK, labelsize=10, pad=7)
    return fig, ax


def save(fig, path: Path) -> None:
    fig.savefig(path, facecolor="white", dpi=150, bbox_inches="tight", pad_inches=0.25)
    plt.close(fig)


def annotated(matrix: pd.DataFrame, title: str, subtitle: str, path: Path) -> None:
    """A fixed 0–1 scale for overlap, or a diverging scale for rank correlations."""
    n = len(matrix)
    width = max(9, n * 0.79 + 2.4)
    height = max(6, n * 0.55 + 2.85)
    fig, ax = canvas(width, height, title, subtitle)
    fig.subplots_adjust(left=1.92 / width, right=0.97, top=1 - 1.12 / height, bottom=1.6 / height)
    values = matrix.to_numpy()
    signed = bool((values < 0).any())
    ax.imshow(
        values, cmap="RdBu" if signed else SCALE, vmin=-1 if signed else 0, vmax=1, aspect="auto"
    )
    ax.set_xticks(range(n), [short(c) for c in matrix.columns], rotation=40, ha="right")
    ax.set_yticks(range(n), [short(c) for c in matrix.index])
    for (i, j), value in np.ndenumerate(values):
        color = "white" if abs(value) >= (0.6 if signed else 0.50) else INK
        ax.text(
            j,
            i,
            f"{value:.2f}" if np.isfinite(value) else "–",
            color=color,
            ha="center",
            va="center",
            size=10,
            weight="bold" if i != j and value >= 0.55 else "normal",
        )
    ax.set_xticks(np.arange(0.5, n - 1), minor=True)
    ax.set_yticks(np.arange(0.5, n - 1), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.4)
    ax.tick_params(which="minor", length=0)
    save(fig, path)


def heatmap(table: pd.DataFrame, labels: pd.Series, title: str, unit: str, path: Path) -> None:
    """Mark changes in the dominant attack while retaining numeric window IDs."""
    width = max(12, table.shape[1] * 0.29 + 3.8)
    height = max(6, 0.2 * len(table) + 3.2)
    fig, ax = canvas(
        width,
        height,
        title,
        "Each column is a flow window. Labels identify the most frequent attack, excluding benign traffic.",
    )
    fig.subplots_adjust(left=2.7 / width, right=0.94, top=1 - 2.4 / height, bottom=0.63 / height)
    image = ax.imshow(
        table,
        aspect="auto",
        interpolation="nearest",
        cmap=SCALE,
        vmin=0,
        vmax=1 if unit == "Normalized score" else None,
    )
    ax.set_yticks(range(len(table)), [short(c) for c in table.index])
    ax.set_xticks(range(table.shape[1]), [name.removeprefix("win_") for name in table.columns])
    ax.set_xlabel("Window", color=MUTED, labelpad=8)
    groups = labels.ne(labels.shift()).cumsum()
    start = 0
    for _, group in labels.groupby(groups):
        if start:
            ax.axvline(start - 0.5, color="white", lw=1.6)
        center = start + (len(group) - 1) / 2
        ax.text(
            center,
            1,
            short(group.iloc[0]),
            transform=ax.get_xaxis_transform(),
            va="bottom",
            ha="left",
            rotation=55,
            size=9,
            color=INK,
            weight="bold",
        )
        start += len(group)
    bar = fig.colorbar(image, ax=ax, pad=0.02, fraction=0.022)
    bar.outline.set_visible(False)
    bar.ax.tick_params(length=0, colors=MUTED)
    bar.set_label(unit, color=MUTED)
    save(fig, path)


def comparison(means: pd.DataFrame, path: Path) -> None:
    """Rank the strongest features using the mean of the four displayed scores."""
    best = means.mean(axis=1).nlargest(12).index
    ranks = means.rank(ascending=False, method="min").loc[best]
    fig, ax = canvas(
        11,
        6.7,
        "Which variables rank highest?",
        f"Top {len(best)} by mean displayed score. Each cell gives the rank within one method across {len(means)} features.",
    )
    fig.subplots_adjust(left=0.28, right=0.97, top=0.76, bottom=0.05)
    ax.set_xlim(-0.5, 3.5)
    ax.set_ylim(len(best) - 0.5, -0.5)
    ax.set_xticks(range(4), TITLES)
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(best)), best)
    for (i, j), rank in np.ndenumerate(ranks.to_numpy()):
        ax.add_patch(
            plt.Rectangle(
                (j - 0.49, i - 0.475),
                0.98,
                0.95,
                color=TEAL if rank <= 3 else "#b6e4df" if rank <= 10 else "#f0f5f8",
            )
        )
        ax.text(
            j,
            i,
            f"{rank:.0f}",
            ha="center",
            va="center",
            weight="bold",
            color="white" if rank <= 3 else INK,
        )
    save(fig, path)


def render(directory: Path, output: Path, *, counts_only: bool = False) -> None:
    def read(name: str) -> pd.DataFrame:
        return pd.read_csv(directory / f"{name}.csv", index_col=0)

    output.mkdir(parents=True, exist_ok=True)
    counts = read("attacks_count_per_window")
    candidates = counts.drop("BENIGN", errors="ignore")
    labels = pd.Series("BENIGN", index=counts.columns)
    if not candidates.empty:
        labels = candidates.idxmax().where(candidates.max() > 0, "BENIGN")
    heatmap(
        np.log1p(counts),
        labels,
        "Traffic composition",
        "log(1 + flows)",
        output / "attacks_count_per_window_heatmap.png",
    )
    if counts_only:
        return

    labels = read("dominant_attacks")["attack"]
    for method, name in zip(METHODS, TITLES, strict=True):
        scores = read(f"scores_{method}")
        filename = "rf" if method == "randomforest" else method
        heatmap(
            scores,
            labels,
            f"{name} feature importance",
            "Normalized score",
            output / f"heatmap_{filename}.png",
        )

    means = read("feature_importances_aggregated_all")
    comparison(means, output / "global_comparison_4_methods.png")
    means.columns = TITLES
    annotated(
        means.corr(method="spearman"),
        "Agreement between methods",
        "Spearman correlation of the mean feature scores across windows.",
        output / "methods_correlation_matrix.png",
    )
    matrix = read("jaccard_matrix")
    k = pd.read_csv(directory / "signatures.csv")["rank"].max()
    annotated(
        matrix,
        "How much do attack signatures overlap?",
        f"Jaccard similarity of the top {k} features per attack.  0 = no shared features     1 = identical sets",
        output / "consensus_attack_similarity_jaccard.png",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("results/csv"))
    parser.add_argument("--output", type=Path, default=Path("results/png"))
    args = parser.parse_args()
    render(args.input, args.output)
