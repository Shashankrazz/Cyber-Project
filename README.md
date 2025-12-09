# Sentinel Log Hunter

Lightweight cybersecurity project that ingests web server access logs, detects common attack patterns (brute force, SQL injection, directory traversal, scanners, sensitive-area probing), and outputs a concise markdown report. Pure Python 3.10+, no external dependencies.

## Features
- Parse Common/Combined web server logs.
- Detect brute force login attempts, SQLi probes, directory traversal, aggressive scanning, and sensitive endpoint access.
- Score findings by severity and produce a markdown summary.
- Ships with sample logs and unit tests.

## Quick Start
```bash
cd /Users/shashankrazz/projects
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m watchdog.cli --log sample_logs/access.log --out report.md
cat report.md
```

## Project Layout
- `watchdog/` core package
  - `parsers.py` log parsing utilities
  - `detectors.py` detection rules
  - `report.py` markdown report generation
  - `cli.py` command-line entrypoint
- `sample_logs/access.log` demonstration data
- `tests/` unit tests for detectors and parsing

## Running Tests
```bash
python -m pytest
```

## Extending
- Add new rules in `watchdog/detectors.py`.
- Wire them into `run_all_detectors` and bump severity mapping if needed.
- Provide new sample logs under `sample_logs/` for easy demos.


