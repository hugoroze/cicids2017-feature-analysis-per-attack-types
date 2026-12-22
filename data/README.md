# Preparing CIC-IDS-2017

You can [inspect the study tables](../docs/tables/) without downloading any traffic. To reproduce the experiment, install the [project dependencies](../README.md#reproduce-the-analysis) first.

## Local preparation

1. Download **MachineLearningCSV.zip** from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html). The pipeline expects the machine learning CSVs with a `Label` column.
2. Extract the archive under `data/raw/`. Nested folders are supported. Keep one copy of each file. The loader checks the [seven required filenames](../src/preprocessing.py) and skips Monday.
3. Run these commands from the repository root.

```bash
python -m src.preprocessing data/raw
python -m src.main --jobs 4
```

If you already have the prepared CSV, put it at `data/cicids2017_filtered.csv` and run only the second command. For a different location, use `--output path/to/file.csv` during preparation and `--input path/to/file.csv` during analysis.

Preparation merges all seven files in memory. Scoring then reads one window at a time. The [preparation notebook](../notebooks/dataset_preprocessing.ipynb) uses the same Python module and includes instructions for Kaggle.

## Reference data checks

| Stage | Expected |
| --- | ---: |
| Input flows from Tuesday through Friday | 2,300,825 |
| Flows after cleaning and window filtering | 1,800,000 |
| Retained windows | 36 |
| Numeric predictors | 64 |
| Label column | `Attack Type` |

The rebuilt CSV matched the archived study input byte for byte. Its SHA-256 digest with LF line endings is `c36670551db740b6abc5616e23b0c2baa8611f34deb93f1e60aa69295c6ebdff`.

A different export or row order can change the digest and the window boundaries. Check the [counts per window](../docs/tables/attacks_count_per_window.csv) before interpreting differences. Keep the raw and prepared data out of Git.

## Attribution

The preparation pipeline adapts [Eric Anacleto Ribeiro's preprocessing work](https://github.com/anacletu/ml-intrusion-detection-cicids2017/blob/9b4f49f3234027e95660adb497a94eed9636f44c/cicids2017-comprehensive-data-processing-for-ml.ipynb). The study preserves individual attack labels and groups flows into consecutive windows in capture-file order.

Dataset reference — I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP, 2018.
