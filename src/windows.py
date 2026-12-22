"""Read flow records in capture order without loading the complete dataset."""

from collections.abc import Iterator
from pathlib import Path

import numpy as np
import pandas as pd

LABEL = "Attack Type"
BENIGN = "BENIGN"
WINDOW_SIZE = 50_000
DEFAULT_INPUT = Path("data/cicids2017_filtered.csv")


def read_windows(path: Path, size: int = WINDOW_SIZE) -> Iterator[pd.DataFrame]:
    """Yield non-overlapping windows, retaining a final partial window."""
    if size < 1:
        raise ValueError("Window size must be positive.")
    with pd.read_csv(path, chunksize=size) as reader:
        for index, frame in enumerate(reader, 1):
            if LABEL not in frame or frame.empty or frame[LABEL].isna().any():
                raise ValueError(f"Window {index} needs nonempty '{LABEL}' labels.")
            yield frame


def feature_matrix(frame: pd.DataFrame) -> pd.DataFrame:
    features = frame.drop(columns=LABEL)
    if features.empty or not all(pd.api.types.is_numeric_dtype(t) for t in features.dtypes):
        raise ValueError("Expected numeric features and a single label column.")
    if not np.isfinite(features.to_numpy()).all():
        raise ValueError("Features must be finite. Run preprocessing first.")
    return features


def dominant_attack(counts: pd.Series) -> str:
    """Most frequent non-benign label, keeping input order for ties."""
    attacks = counts.drop(BENIGN, errors="ignore")
    return str(attacks.idxmax()) if not attacks.empty else BENIGN
