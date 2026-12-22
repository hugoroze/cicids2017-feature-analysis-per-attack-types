from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.analysis import analyze
from src.plots import render
from src.scoring import METHODS, normalize
from src.similarity import jaccard_matrix, signatures
from src.windows import BENIGN, LABEL


def test_normalization():
    np.testing.assert_allclose(normalize([5, 5]), [0, 0])
    np.testing.assert_allclose(normalize([np.nan, 1, 2]), [0, 0.5, 1])
    np.testing.assert_allclose(normalize([-1, 0, 1]), [0, 0.5, 1])


def test_consensus_before_selection_and_overlap():
    scores = pd.DataFrame(
        {"w1": [4, 0, 2], "w2": [1, 2, 2], "w3": [0, 3, 4]}, index=["x", "y", "z"]
    )
    labels = pd.Series({"w1": "A", "w2": "A", "w3": "B"})
    ranks = signatures(scores, labels, 2)
    assert ranks.feature.tolist() == ["x", "z", "z", "y"]
    assert ranks.score.tolist() == [2.5, 2, 4, 3]
    similarity = jaccard_matrix(ranks)
    np.testing.assert_allclose(similarity, [[1, 1 / 3], [1 / 3, 1]])
    with pytest.raises(ValueError):
        signatures(scores, labels, 4)


def test_pipeline_and_figures(tmp_path: Path):
    source = tmp_path / "study.csv"
    directory = tmp_path / "csv"
    labels = [BENIGN] * 20 + [BENIGN, "X"] * 10 + [BENIGN, "Y"] * 10
    rng = np.random.default_rng(42)
    pd.DataFrame(
        {"a": np.arange(60) % 2, "b": rng.normal(size=60), "c": rng.normal(size=60), LABEL: labels}
    ).to_csv(source, index=False)
    analyze(source, directory, size=20, top_k=2)
    counts = pd.read_csv(directory / "attacks_count_per_window.csv", index_col=0)
    assert counts.sum().tolist() == [20, 20, 20]
    assert counts.columns.tolist() == ["win_1", "win_2", "win_3"]
    for method in METHODS:
        scores = pd.read_csv(directory / f"scores_{method}.csv", index_col=0)
        assert scores.columns.tolist() == ["win_2", "win_3"]
        assert np.isfinite(scores).all().all()
    render(directory, tmp_path / "figures")
    assert len(list((tmp_path / "figures").glob("*.png"))) == 8


def test_benign_only_counts_and_validation(tmp_path):
    source = tmp_path / "study.csv"
    pd.DataFrame({"a": range(20), LABEL: [BENIGN] * 20}).to_csv(source, index=False)
    analyze(source, tmp_path, counts_only=True)
    assert not (tmp_path / "signatures.csv").exists()
    with pytest.raises(ValueError, match="No mixed-class"):
        analyze(source, tmp_path)
