"""Command-line entry point for the CIC-IDS-2017 analysis."""

import argparse
import sys
from pathlib import Path

# Keep the original `python src/main.py` command working from a checkout.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.analysis import analyze
from src.windows import DEFAULT_INPUT, WINDOW_SIZE


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=Path("results"))
    parser.add_argument("--window-size", type=int, default=WINDOW_SIZE)
    parser.add_argument("--top-k", type=int, default=20)
    parser.add_argument("--jobs", type=int, default=1, help="Parallel workers (-1 for all cores)")
    parser.add_argument("--counts-only", action="store_true", help="Skip feature ranking")
    parser.add_argument("--no-plots", action="store_true", help="Only generate CSVs")
    args = parser.parse_args(argv)
    if not args.input.is_file():
        parser.error(f"Missing {args.input}. See data/README.md for preparation instructions.")
    if args.jobs == 0:
        parser.error("--jobs must be nonzero.")
    directory = args.output / "csv"
    try:
        analyze(
            args.input,
            directory,
            size=args.window_size,
            top_k=args.top_k,
            jobs=args.jobs,
            counts_only=args.counts_only,
        )
    except ValueError as exc:
        parser.error(str(exc))
    if not args.no_plots:
        from src.plots import render

        render(directory, args.output / "png", counts_only=args.counts_only)
    print(f"Results saved in {args.output}")


if __name__ == "__main__":
    main()
