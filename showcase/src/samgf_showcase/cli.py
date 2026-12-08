"""Command line: samgf-showcase --out showcase/output"""
import argparse
import json
import sys
from pathlib import Path

from .scenario import SEED, run


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="samgf-showcase",
                                     description="Run the synthetic dental clinic showcase and write the PDF report")
    parser.add_argument("--out", default="showcase/output", help="output folder (default: showcase/output)")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)
    print(json.dumps(run(Path(args.out), args.seed), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
