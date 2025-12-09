"""Detection rules for access logs."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Tuple

SuspiciousFinding = Dict[str, object]


def _window_counts(
    events: Iterable[Dict[str, object]], key: str, window_minutes: int
) -> Dict[Tuple[str, str], int]:
    """Count events per key per window bucket."""
    buckets: Dict[Tuple[str, str], int] = defaultdict(int)
    for evt in events:
        stamp: datetime = evt.get("time")  # type: ignore
        if not stamp:
            continue
        bucket = stamp.replace(second=0, microsecond=0)
        bucket = bucket - timedelta(minutes=stamp.minute % window_minutes)
        buckets[(evt.get(key), bucket.isoformat())] += 1
    return buckets


def detect_bruteforce(logs: Iterable[Dict[str, object]], threshold: int = 8) -> List[SuspiciousFinding]:
    """Detect many auth failures from same IP in short windows."""
    failures = [l for l in logs if l.get("status") in {401, 403}]
    counts = _window_counts(failures, "ip", window_minutes=10)
    findings: List[SuspiciousFinding] = []
    for (ip, bucket), count in counts.items():
        if count >= threshold:
            findings.append(
                {
                    "rule": "bruteforce_login",
                    "ip": ip,
                    "window_start": bucket,
                    "failures": count,
                    "severity": "high",
                    "evidence": f"{count} failures in 10m window",
                }
            )
    return findings


SQLI_PATTERNS = [
    "union select",
    "' or 1=1",
    "\" or 1=1",
    "sleep(",
    "benchmark(",
    "load_file(",
]


def detect_sqli(logs: Iterable[Dict[str, object]]) -> List[SuspiciousFinding]:
    """Detect SQL injection probes in request paths."""
    findings: List[SuspiciousFinding] = []
    for log in logs:
        path = (log.get("path") or "").lower()
        for pat in SQLI_PATTERNS:
            if pat in path:
                findings.append(
                    {
                        "rule": "sqli_probe",
                        "ip": log.get("ip"),
                        "path": log.get("path"),
                        "severity": "critical",
                        "evidence": f"Matched pattern '{pat}'",
                    }
                )
                break
    return findings


def detect_traversal(logs: Iterable[Dict[str, object]]) -> List[SuspiciousFinding]:
    """Detect directory traversal attempts."""
    findings: List[SuspiciousFinding] = []
    for log in logs:
        path = log.get("path") or ""
        if ".." in path:
            findings.append(
                {
                    "rule": "path_traversal",
                    "ip": log.get("ip"),
                    "path": path,
                    "severity": "high",
                    "evidence": "Found '../' in path",
                }
            )
    return findings


def detect_scanner(logs: Iterable[Dict[str, object]], threshold: int = 20) -> List[SuspiciousFinding]:
    """Detect broad scanning by counting unique paths per IP."""
    paths_by_ip: Dict[str, set] = defaultdict(set)
    for log in logs:
        ip = log.get("ip")
        path = log.get("path")
        if ip and path:
            paths_by_ip[ip].add(path)

    findings: List[SuspiciousFinding] = []
    for ip, paths in paths_by_ip.items():
        if len(paths) >= threshold:
            findings.append(
                {
                    "rule": "wide_scan",
                    "ip": ip,
                    "paths": len(paths),
                    "severity": "medium",
                    "evidence": f"{len(paths)} unique paths touched",
                }
            )
    return findings


SENSITIVE_PATHS = [
    "/wp-admin",
    "/admin",
    "/phpmyadmin",
    "/.git",
    "/server-status",
    "/login",
]


def detect_sensitive_access(logs: Iterable[Dict[str, object]]) -> List[SuspiciousFinding]:
    """Detect access to sensitive panels."""
    findings: List[SuspiciousFinding] = []
    for log in logs:
        path = log.get("path") or ""
        for target in SENSITIVE_PATHS:
            if path.startswith(target):
                findings.append(
                    {
                        "rule": "sensitive_access",
                        "ip": log.get("ip"),
                        "path": path,
                        "severity": "medium",
                        "evidence": f"Accessed {target}",
                    }
                )
                break
    return findings


def run_all_detectors(logs: List[Dict[str, object]]) -> List[SuspiciousFinding]:
    """Run every detector and flatten findings."""
    return (
        detect_bruteforce(logs)
        + detect_sqli(logs)
        + detect_traversal(logs)
        + detect_scanner(logs)
        + detect_sensitive_access(logs)
    )


