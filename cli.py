"""Command-line interface for Sentinel Log Hunter."""

import argparse
from pathlib import Path
from typing import List

from . import detectors, parsers, report


def load_logs(path: Path) -> List[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return list(parsers.parse_lines(handle))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect suspicious patterns in web access logs."
    )
    parser.add_argument(
        "--log",
        required=True,
        type=Path,
        help="Path to access log file (combined format recommended).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional path to write markdown report.",
    )
    args = parser.parse_args()

    if not args.log.exists():
        raise SystemExit(f"Log file not found: {args.log}")

    logs = load_logs(args.log)
    findings = detectors.run_all_detectors(logs)
    md = report.to_markdown(findings)

    print(md)
    if args.out:
        args.out.write_text(md, encoding="utf-8")
        print(f"\nReport written to {args.out}")


if __name__ == "__main__":
    main()


