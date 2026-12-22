"""Check published results without access to the underlying network traffic."""

from pathlib import Path

import numpy as np
import pandas as pd

from src.analysis import summarize
from src.similarity import jaccard_matrix, signatures
from src.windows import BENIGN

TABLES = Path(__file__).resolve().parents[1] / "docs" / "tables"


def test_reference_windows():
    counts = pd.read_csv(TABLES / "attacks_count_per_window.csv", index_col=0)
    labels = pd.read_csv(TABLES / "dominant_attacks.csv", index_col=0)["attack"]
    assert counts.shape == (15, 36)
    assert (counts.sum() == 50_000).all()
    assert counts.drop(BENIGN).idxmax().equals(labels)
    assert labels.nunique() == 11


def test_rebuild_published_signatures():
    consensus = pd.read_csv(
        TABLES / "scores_consensus.csv", index_col=0, float_precision="round_trip"
    )
    assert consensus.shape == (64, 36)
    labels = pd.read_csv(TABLES / "dominant_attacks.csv", index_col=0)["attack"]
    ranking = signatures(consensus, labels, top_k=20)
    pd.testing.assert_frame_equal(ranking, pd.read_csv(TABLES / "signatures.csv"))
    matrix = jaccard_matrix(ranking)
    published = pd.read_csv(TABLES / "jaccard_matrix.csv", index_col=0)
    pd.testing.assert_frame_equal(matrix, published, check_names=False)
    np.testing.assert_array_equal(np.diag(matrix), np.ones(11))


def test_permutation_conventions(tmp_path):
    from shutil import copyfile

    for path in [*TABLES.glob("scores_*.csv"), TABLES / "dominant_attacks.csv"]:
        if path.name != "scores_consensus.csv":
            copyfile(path, tmp_path / path.name)
    summarize(tmp_path)
    for name in ("scores_consensus", "signatures", "jaccard_matrix", "jaccard_signed_permutation"):
        expected = pd.read_csv(TABLES / f"{name}.csv", index_col=0)
        actual = pd.read_csv(tmp_path / f"{name}.csv", index_col=0)
        pd.testing.assert_frame_equal(actual, expected)
    primary = pd.read_csv(tmp_path / "jaccard_matrix.csv", index_col=0)
    signed = pd.read_csv(tmp_path / "jaccard_signed_permutation.csv", index_col=0)
    np.testing.assert_allclose(primary.at["DDoS", "Web Attack - XSS"], 4 / 36)
    np.testing.assert_allclose(signed.at["DDoS", "Web Attack - XSS"], 7 / 33)
