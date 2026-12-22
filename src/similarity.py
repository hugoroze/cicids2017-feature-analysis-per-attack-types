"""Compare top-ranked feature sets across dominant attack labels."""

import pandas as pd


def signatures(consensus: pd.DataFrame, labels: pd.Series, top_k: int) -> pd.DataFrame:
    """Average over equally weighted windows before selecting the top k."""
    if not 1 <= top_k <= len(consensus):
        raise ValueError(f"Top k must be between 1 and {len(consensus)}.")
    means = consensus.T.groupby(labels).mean()
    records = [
        (label, rank, feature, score)
        for label, scores in means.iterrows()
        for rank, (feature, score) in enumerate(scores.nlargest(top_k).items(), 1)
    ]
    return pd.DataFrame(records, columns=["attack", "rank", "feature", "score"])


def jaccard_matrix(ranking: pd.DataFrame) -> pd.DataFrame:
    """Pairwise intersection over union, with a row and column per signature."""
    sets = ranking.groupby("attack")["feature"].agg(set)
    return pd.DataFrame(
        [[len(a & b) / len(a | b) for b in sets] for a in sets],
        index=sets.index,
        columns=sets.index,
    )
