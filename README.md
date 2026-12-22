# Which network features matter for each attack?

**Machine learning for intrusion detection** · Research internship at the Federal University of Uberlândia (UFU), Brazil

![Python 3.12](https://img.shields.io/badge/Python-3.12-315b7d)
[![Tests](https://github.com/hugoroze/cicids2017-feature-analysis-per-attack-types/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/hugoroze/cicids2017-feature-analysis-per-attack-types/actions/workflows/tests.yml)
[![License MIT](https://img.shields.io/badge/License-MIT-00766f)](LICENSE)

I compared four ways of ranking network flow features on **1.8 million CIC-IDS-2017 flows**. The highest-ranked variables changed with the attack. TCP window size stood out for web attacks, while TCP flags were more informative for port scans.

[Results and figures](docs/results.md) · [Methodology](docs/methodology.md) · [Reproduce the analysis](#reproduce-the-analysis) · [Downloadable tables](docs/tables/)

![Pairwise Jaccard similarity between 11 attack signatures, each containing 20 features](docs/figures/consensus_attack_similarity_jaccard.png)

**How to read the matrix.** Web Brute Force and XSS share 15 of their 20 highest-ranked features (Jaccard 0.60). DDoS and XSS share just four (0.11). These values measure feature overlap. The study does not estimate classification accuracy on unseen traffic.

## What the rankings reveal

| Dominant attack | Highest-ranked feature | What it describes |
| --- | --- | --- |
| Web Brute Force and XSS | `Init_Win_bytes_backward` | Initial TCP window advertised in the reverse direction |
| DoS Hulk | `Bwd Packet Length Mean` | Average size of packets in the reverse direction |
| PortScan | `PSH Flag Count` | Number of packets with the TCP PSH flag |

[Explore the top 20 features for each attack](docs/tables/signatures.csv)

## How I compared attacks

1. **Prepare the data.** I adapted the preprocessing pipeline to preserve individual attack labels and capture-file order. After filtering, 36 non-overlapping windows of 50,000 flows remained.
2. **Rank 64 predictors per window.** I combined random forest impurity importance, permutation importance, ANOVA F scores and mutual information.
3. **Build 11 signatures.** I grouped windows by the most frequent non-benign label, averaged the normalized consensus scores and compared each pair of top-20 feature sets.

Nine windows contain multiple attack types. For example, window 20 contains both XSS and SQL injection, but only XSS receives the window label. Three of the 14 attack types never dominate a window. The [methodology](docs/methodology.md) explains how this affects interpretation.

## Reproduce the analysis

From the repository root, create a Python 3.12 virtual environment with `python -m venv .venv`. Activate it using `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on macOS and Linux.

```bash
python -m pip install -r requirements.txt
```

**Redraw all eight figures without downloading the dataset** using the included summary tables.

```bash
python -m src.plots --input docs/tables --output results/png
```

**Run the full study** after extracting the [CIC-IDS-2017 machine learning CSVs](data/README.md) under `data/raw/`.

```bash
python -m src.preprocessing data/raw
python -m src.main --jobs 4
```

The analysis writes tables to `results/csv/` and charts to `results/png/`. Use `python -m src.main --counts-only` for traffic composition or `python -m src.main --help` for other options. The [notebook](notebooks/dataset_preprocessing.ipynb) also supports Kaggle.

### Development

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
ruff check src tests
ruff format --check src tests
```

The [test suite](tests/) covers preprocessing, scoring, signature overlap and figure generation. It also reconstructs the study matrix from the published consensus scores without raw traffic. [GitHub Actions](.github/workflows/tests.yml) runs these checks on every push and pull request.

## Research context and credits

I conducted this research at UFU's Faculty of Computing (FACOM) in Brazil under the supervision of Rodrigo Sanches Miani, with guidance from Elaine Fari.

The [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html) created CIC-IDS-2017. I adapted [Eric Anacleto Ribeiro's preprocessing work](https://github.com/anacletu/ml-intrusion-detection-cicids2017/tree/9b4f49f3234027e95660adb497a94eed9636f44c). See the [data guide](data/README.md) for attribution and input checks.

Code released under the [MIT License](LICENSE).
