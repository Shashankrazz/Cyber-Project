import pathlib

from watchdog import detectors, parsers


def load_sample():
    path = pathlib.Path(__file__).parent.parent / "sample_logs" / "access.log"
    with path.open() as handle:
        return list(parsers.parse_lines(handle))


def test_bruteforce_detects():
    logs = load_sample()
    findings = detectors.detect_bruteforce(logs, threshold=5)
    assert any(f["rule"] == "bruteforce_login" for f in findings)


def test_sqli_detects():
    logs = load_sample()
    findings = detectors.detect_sqli(logs)
    assert any(f["rule"] == "sqli_probe" for f in findings)


def test_traversal_detects():
    logs = load_sample()
    findings = detectors.detect_traversal(logs)
    assert any(f["rule"] == "path_traversal" for f in findings)


def test_scanner_detects():
    logs = load_sample()
    findings = detectors.detect_scanner(logs, threshold=10)
    assert any(f["rule"] == "wide_scan" for f in findings)


def test_sensitive_access_detects():
    logs = load_sample()
    findings = detectors.detect_sensitive_access(logs)
    assert any(f["rule"] == "sensitive_access" for f in findings)


