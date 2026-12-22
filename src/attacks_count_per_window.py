"""Compatibility entry point for the original counts-only command."""

import sys

if __package__:
    from .main import main
else:
    from main import main


if __name__ == "__main__":
    main(["--counts-only", *sys.argv[1:]])
