"""Build the study CSV from the seven MachineLearningCSV attack-day captures."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .windows import BENIGN, DEFAULT_INPUT, LABEL, WINDOW_SIZE

CAPTURES = (
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
)


def capture_paths(root: Path) -> list[Path]:
    """Fail on missing or ambiguous input instead of silently shifting windows."""
    paths = []
    for name in CAPTURES:
        matches = list(root.rglob(name))
        if len(matches) != 1:
            raise ValueError(f"Expected one {name} under {root}, found {len(matches)}.")
        paths.append(matches[0])
    return paths


def clean(data: pd.DataFrame) -> pd.DataFrame:
    """Preserve first occurrences of rows and identical columns, in input order."""
    data.columns = data.columns.str.strip()
    if "Label" not in data or not data.columns.is_unique:
        raise ValueError("Expected distinct MachineLearningCSV columns including Label.")
    data = data.drop_duplicates(ignore_index=True)
    keep = []
    for name in data.columns.drop("Label"):
        if not any(data[name].equals(data[prev]) for prev in keep):
            keep.append(name)
    data = data[keep + ["Label"]]
    data.replace([np.inf, -np.inf], np.nan, inplace=True)
    data = data.dropna()
    keep = [name for name in keep if data[name].nunique() > 1]
    result = data[keep].copy()
    result[LABEL] = data["Label"].str.replace(r"[^\x00-\x7F]+", "-", regex=True).str.strip()
    return result.reset_index(drop=True)


def retain_attack_windows(data: pd.DataFrame, size: int = WINDOW_SIZE) -> pd.DataFrame:
    """Keep entire blocks containing attacks, including their benign flows."""
    groups = np.arange(len(data)) // size
    keep = data[LABEL].ne(BENIGN).groupby(groups).transform("any")
    return data.loc[keep].reset_index(drop=True)


def load_captures(paths: list[Path]) -> pd.DataFrame:
    frames = [pd.read_csv(p, encoding_errors="replace") for p in paths]
    if any(not frame.columns.equals(frames[0].columns) for frame in frames):
        raise ValueError("Capture headers differ.")
    combined = pd.concat(frames, ignore_index=True)
    del frames
    print(f"Loaded {len(combined):,} flows from {len(paths)} files.", flush=True)
    return combined


def prepare(root: Path, output: Path) -> None:
    paths = capture_paths(root)
    if output.resolve() in (p.resolve() for p in paths):
        raise ValueError("Output must be separate from the capture files.")
    filtered = retain_attack_windows(clean(load_captures(paths)))
    if filtered.empty:
        raise ValueError("No attack windows found.")
    output.parent.mkdir(parents=True, exist_ok=True)
    filtered.to_csv(output, index=False, lineterminator="\n")
    print(f"Saved {len(filtered):,} flows and {filtered.shape[1] - 1} features to {output}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path, help="Folder containing the extracted CSV files")
    parser.add_argument("--output", type=Path, default=DEFAULT_INPUT)
    args = parser.parse_args()
    prepare(args.raw, args.output)


if __name__ == "__main__":
    main()
