# What changes across attacks?

Across 36 windows, the same feature can lead one ranking and contribute little in the next. The four methods also disagree about which signals deserve the highest rank. All results below come from the [included tables](tables/).

## Comparing the four methods

![Feature ranks across random forest, permutation importance, ANOVA and mutual information](figures/global_comparison_4_methods.png)

Destination port ranked first for three methods and seventh for ANOVA. The maximum backward packet length ranked fifth for ANOVA and 57th for permutation importance. Different methods therefore produce materially different shortlists even on the same traffic.

Port numbers are particularly sensitive to the services and scenarios in the capture. A high port ranking is a reason to check whether the model has learned the experimental setup. Testing on a different network would help answer that question.

[Mean scores](tables/feature_importances_aggregated_all.csv) · [Random forest](tables/scores_randomforest.csv) · [Permutation](tables/scores_permutation.csv) · [ANOVA](tables/scores_anova.csv) · [Mutual information](tables/scores_mutual_info.csv)

## Comparing windows

![Random forest importance for 64 features across 36 retained windows](figures/heatmap_rf.png)

Each column shows the relative importance of 64 variables in one window. Darker cells indicate higher scores. Mean backward packet length stays prominent across the five DoS Hulk windows (9–13). The group of four Bot windows (25–28) shows a different pattern, with destination port consistently near the top.

| Dominant label | Windows | Highest-ranked feature across methods |
| --- | ---: | --- |
| FTP-Patator | 1–2 | Destination Port |
| SSH-Patator | 3–7 | Destination Port |
| DoS slowloris | 8 | Destination Port |
| DoS Hulk | 9–13 | Bwd Packet Length Mean |
| DoS GoldenEye | 14–18 | Bwd Packet Length Std |
| Web Brute Force | 19 | Init_Win_bytes_backward |
| Web XSS | 20 | Init_Win_bytes_backward |
| Infiltration | 21–24 | Destination Port |
| Bot | 25–28 | Destination Port |
| PortScan | 29–32 | PSH Flag Count |
| DDoS | 33–36 | Destination Port |

[All 220 ranked entries](tables/signatures.csv) · [Window consensus scores](tables/scores_consensus.csv)

## How sensitive is the overlap?

![Top-20 Jaccard overlap across 11 attack signatures](figures/consensus_attack_similarity_jaccard.png)

Web Brute Force and XSS share 15 features. DoS Hulk and FTP-Patator also share 15, despite their different labels. A large overlap can reflect common traffic characteristics across different attack families.

The number of features selected affects the comparison. Repeating the set comparison on the same scores gives the following Jaccard indices, rounded to two decimals.

| Pair | Top 10 | Top 20 | Top 30 |
| --- | ---: | ---: | ---: |
| Web Brute Force and XSS | 0.43 | 0.60 | 0.88 |
| DoS Hulk and FTP-Patator | 0.54 | 0.60 | 0.71 |
| DDoS and XSS | 0.11 | 0.11 | 0.36 |

The treatment of negative permutation scores matters too. At 20 features, DDoS and XSS share four features when negative drops are clipped and seven when retained. The [primary matrix](tables/jaccard_matrix.csv) matches the internship report. The [signed variant](tables/jaccard_signed_permutation.csv) reproduces the earlier repository convention. The [methodology](methodology.md) explains the calculation.

## What the window labels hide

![Flow counts by label for each retained window, on a logarithmic scale](figures/attacks_count_per_window_heatmap.png)

Benign traffic accounts for 1,374,259 of 1,800,000 retained flows (76.35%). Nine windows contain more than one attack label. DoS Slowhttptest, Heartbleed and web SQL injection appear in the data but are never the most frequent attack in a window. This explains why the matrix contains 11 signatures for 14 attack labels.

The XSS and web brute force signatures each come from one window. Their high overlap is an observation about these captures. It needs validation across additional sessions before it can guide feature selection in a deployed detector.

[Counts](tables/attacks_count_per_window.csv) · [Percentages](tables/attacks_percent_per_window.csv) · [Back to the project](../README.md)
