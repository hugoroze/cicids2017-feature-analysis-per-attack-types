"""Four feature rankings and the window-level consensus used in the study."""

import warnings

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import f_classif, mutual_info_classif
from sklearn.inspection import permutation_importance

SEED = 42
METHODS = ("randomforest", "permutation", "anova", "mutual_info")


def normalize(values: np.ndarray) -> np.ndarray:
    """Min-max scale one ranking. Constant features can produce undefined F scores."""
    values = np.nan_to_num(np.asarray(values, dtype=float))
    low, high = values.min(), values.max()
    if low == high:
        return np.zeros_like(values)
    return (values - low) / (high - low)


def score_window(x: pd.DataFrame, y: pd.Series, jobs: int) -> pd.DataFrame:
    """Fit once per window. Fail the run if any method fails."""
    forest = RandomForestClassifier(
        n_estimators=100,
        max_depth=5,
        class_weight="balanced_subsample",
        random_state=SEED,
        n_jobs=jobs,
    ).fit(x, y)
    # Parallelize over columns only, avoiding nested pools for tree prediction.
    forest.n_jobs = 1
    permutation = permutation_importance(
        forest, x, y, n_repeats=3, random_state=SEED, n_jobs=jobs
    ).importances_mean
    with warnings.catch_warnings(), np.errstate(divide="ignore", invalid="ignore"):
        warnings.filterwarnings("ignore", message="Features .* are constant", category=UserWarning)
        anova, _ = f_classif(x, y)
    mutual_info = mutual_info_classif(x, y, n_neighbors=3, random_state=SEED, n_jobs=jobs)
    # The report combined the four displayed rankings, clipping negative
    # accuracy drops before scaling. Retain the signed variant for comparison.
    raw = (forest.feature_importances_, permutation.clip(min=0), anova, mutual_info)
    scores = pd.DataFrame(
        {name: normalize(values) for name, values in zip(METHODS, raw, strict=True)},
        index=x.columns,
    )
    scores["signed_consensus"] = (
        scores["randomforest"] + normalize(permutation) + scores["anova"] + scores["mutual_info"]
    )
    return scores
