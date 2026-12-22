# How the study compares attack signatures

The unit of analysis is a **window of flows**. A score describes how well a variable separates the labels present in that window. Grouping windows by their most frequent attack makes the comparison possible, but it does not isolate a causal effect of the attack.

## 1. Prepare the traffic

The [preparation script](../src/preprocessing.py) concatenates seven capture files in weekday and session order, preserving each file's row order. Monday contains only benign flows and is omitted. The CSVs provide no timestamp for a separate time sort, so a window represents a flow count and has no fixed duration.

The pipeline removes duplicate rows, exact duplicate columns, invalid rows and constant predictors. It repairs malformed separators in web attack names and keeps the original attack categories. There is no pairwise correlation threshold. The prepared file has **65 columns including the label**, leaving 64 numeric predictors.

The pipeline divides the cleaned rows into contiguous blocks of 50,000, discards entirely benign blocks and keeps all rows in the remaining blocks. The [data guide](../data/README.md) includes the reference digest. A different analysis window size regroups the already filtered CSV and can cross gaps left by discarded blocks.

## 2. Attribute each window

For each retained window, the analysis counts every label and assigns the most frequent non-benign label. All classes in the window contribute to scoring, including benign traffic. Windows with fewer than ten rows or fewer than two classes appear only in the counts.

For example, window 20 contains 49,794 benign flows, 185 web XSS flows and 21 SQL injection flows. XSS labels the window. SQL injection influences the scores but never receives a signature of its own.

[Inspect the counts](tables/attacks_count_per_window.csv) · [Inspect the window labels](tables/dominant_attacks.csv)

## 3. Score each feature

| Method | Implementation | What a high score means |
| --- | --- | --- |
| Random forest | 100 trees, depth 5, balanced subsamples | Splits using the feature reduced Gini impurity |
| Permutation | Mean accuracy drop after three shuffles of the fitted forest's input column | The forest relies on that feature for its predictions |
| ANOVA | Per-feature F statistic from `f_classif` | Class means differ relative to within-class variation |
| Mutual information | `mutual_info_classif` with three neighbours | The variable carries information about the class, including nonlinear dependencies |

The random seed is 42. Each method's vector is scaled independently to [0, 1] within each window. Constant score vectors become zeros. Undefined scores for constant features are replaced with zero before scaling. The four normalized scores are **summed**, giving a maximum consensus score of four. Scaling makes relative rankings comparable while removing absolute effect sizes.

The primary analysis clips negative permutation drops to zero before scaling, then sums the four displayed rankings. This reproduces the matrix in the internship report. The [consensus table](tables/scores_consensus.csv) is the source for rebuilding signatures.

The [earlier script](https://github.com/hugoroze/cicids2017-feature-analysis-per-attack-types/blob/4903e0d/src/main.py) also clipped negatives for the standalone permutation chart, but retained them when scaling the permutation contribution to the consensus. The pipeline saves that [alternative consensus](tables/scores_signed_consensus.csv) and [matrix](tables/jaccard_signed_permutation.csv) separately. This isolates the effect of one preprocessing choice without retraining the forest.

## 4. Compare signatures

Each window has equal weight within its assigned attack. The study averages the consensus vectors, keeps the 20 highest-ranked features for each attack and compares their sets using the Jaccard index.

$$
J(A,B) = \frac{|A \cap B|}{|A \cup B|}
$$

For two sets of 20 features sharing 15, the union contains 25 features and the index is 0.60. The index ignores score magnitude and rank within the selected set. Ties follow input feature order.

The [reference tests](../tests/test_reference.py) reconstruct the published rankings and similarity matrix from window scores. Run them with `python -m pytest -q tests/test_reference.py` after installing the development dependencies.

## Interpretation limits

- **Mixed windows.** Nine of the 36 windows contain multiple attack types. Some signatures rely on one window. The [results](results.md) include their support.
- **Scenario dependence.** Capture-specific ports and application behaviour can be strong predictors. A different network may produce different rankings.
- **In-sample scoring.** The forest and permutation analysis use the same flows. These exploratory scores do not estimate detection accuracy on unseen traffic.
- **Selection effects.** Removing benign-only windows changes the traffic distribution. This experiment cannot estimate a deployment false-positive rate.

A useful follow-up would repeat the ranking on held-out captures, with and without destination port, and compare the sensitivity of the result to window size and the top-k cutoff.
