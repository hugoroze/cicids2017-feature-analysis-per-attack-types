from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.preprocessing import CAPTURES, capture_paths, clean, prepare, retain_attack_windows
from src.windows import BENIGN, LABEL, dominant_attack, feature_matrix, read_windows


def test_clean_removes_redundancy_and_repairs_labels():
    raw = pd.DataFrame(
        {
            " Port": [80, 80, 81, 82, 83],
            "duplicate": [80, 80, 81, 82, 83],
            "constant": [1] * 5,
            "duration": [1, 1, 2, np.inf, np.nan],
            " Label": [BENIGN, BENIGN, "Web Attack \ufffd XSS", "A", "B"],
        }
    )
    cleaned = clean(raw)
    assert cleaned.columns.tolist() == ["Port", "duration", LABEL]
    assert cleaned[LABEL].tolist() == [BENIGN, "Web Attack - XSS"]
    assert cleaned.Port.tolist() == [80, 81]


def test_retain_whole_windows_in_order():
    data = pd.DataFrame({"n": range(5), LABEL: [BENIGN, BENIGN, "B", BENIGN, "A"]})
    assert retain_attack_windows(data, 2).n.tolist() == [2, 3, 4]


def test_capture_order_and_missing_files(tmp_path: Path):
    with pytest.raises(ValueError, match="Tuesday"):
        capture_paths(tmp_path)
    for i, name in reversed(list(enumerate(CAPTURES))):
        pd.DataFrame({"port": [i], " Label": ["A"]}).to_csv(tmp_path / name, index=False)
    output = tmp_path / "prepared.csv"
    prepare(tmp_path, output)
    assert pd.read_csv(output).port.tolist() == list(range(7))
    (tmp_path / "extra").mkdir()
    (tmp_path / "extra" / CAPTURES[0]).touch()
    with pytest.raises(ValueError, match="found 2"):
        capture_paths(tmp_path)


def test_partial_window_and_benign_majority(tmp_path: Path):
    source = tmp_path / "prepared.csv"
    pd.DataFrame({"n": range(5), LABEL: [BENIGN, BENIGN, "B", "A", BENIGN]}).to_csv(
        source, index=False
    )
    windows = list(read_windows(source, 4))
    assert [len(frame) for frame in windows] == [4, 1]
    assert dominant_attack(windows[0][LABEL].value_counts()) == "B"
    assert dominant_attack(windows[1][LABEL].value_counts()) == BENIGN


@pytest.mark.parametrize("value", [np.nan, np.inf, "bad"])
def test_invalid_features(value):
    with pytest.raises(ValueError):
        feature_matrix(pd.DataFrame({"n": [value], LABEL: ["A"]}))
