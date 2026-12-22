"""Run the window study and export small, auditable tables."""

from pathlib import Path

import pandas as pd

from .scoring import METHODS, score_window
from .similarity import jaccard_matrix, signatures
from .windows import BENIGN, LABEL, WINDOW_SIZE, dominant_attack, feature_matrix, read_windows


def save_counts(counts: dict[str, pd.Series], directory: Path) -> None:
    table = pd.DataFrame(counts).fillna(0).astype(int).sort_index()
    directory.mkdir(parents=True, exist_ok=True)
    table.to_csv(directory / "attacks_count_per_window.csv")
    (100 * table / table.sum()).to_csv(directory / "attacks_percent_per_window.csv")


def analyze(
    path: Path,
    directory: Path,
    *,
    size: int = WINDOW_SIZE,
    top_k: int = 20,
    jobs: int = 1,
    counts_only: bool = False,
) -> None:
    """Stream windows. Single-class windows contribute counts but no feature ranking."""
    counts = {}
    labels = {}
    scores = {}
    for number, frame in enumerate(read_windows(path, size), 1):
        window = f"win_{number}"
        y = frame[LABEL]
        counts[window] = y.value_counts()
        label = dominant_attack(counts[window])
        print(f"{window}  {len(frame):,} flows  {label}", flush=True)
        if counts_only or label == BENIGN or len(frame) < 10 or y.nunique() < 2:
            continue
        x = feature_matrix(frame)
        if not 1 <= top_k <= x.shape[1]:
            raise ValueError(f"Top k must be between 1 and {x.shape[1]}.")
        scores[window] = score_window(x, y, jobs)
        labels[window] = label

    save_counts(counts, directory)
    if counts_only:
        return
    if not scores:
        raise ValueError("No mixed-class windows with at least 10 flows to analyze.")

    tables = {}
    for method in (*METHODS, "consensus"):
        table = pd.DataFrame({key: value[method] for key, value in scores.items()})
        table.to_csv(directory / f"scores_{method}.csv")
        tables[method] = table
    aggregate = pd.DataFrame({method: tables[method].mean(axis=1) for method in METHODS})
    aggregate.to_csv(directory / "feature_importances_aggregated_all.csv")
    ranking = signatures(tables["consensus"], pd.Series(labels), top_k)
    ranking.to_csv(directory / "signatures.csv", index=False)
    jaccard_matrix(ranking).to_csv(directory / "jaccard_matrix.csv")
    pd.Series(labels, name="attack").to_csv(
        directory / "dominant_attacks.csv", index_label="window"
    )
