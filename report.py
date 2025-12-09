"""Markdown report generator."""

from collections import Counter
from typing import Dict, List


def summarize(findings: List[Dict[str, object]]) -> Dict[str, object]:
    """Aggregate findings by severity and rule."""
    severities = Counter(f["severity"] for f in findings)
    rules = Counter(f["rule"] for f in findings)
    return {
        "total": len(findings),
        "by_severity": dict(severities),
        "by_rule": dict(rules),
    }


def to_markdown(findings: List[Dict[str, object]]) -> str:
    """Create a markdown report."""
    summary = summarize(findings)
    lines = [
        "# Sentinel Log Hunter Report",
        "",
        f"- Total findings: {summary['total']}",
    ]

    if summary["by_severity"]:
        lines.append("- By severity:")
        for sev, count in sorted(summary["by_severity"].items(), key=lambda x: x[0]):
            lines.append(f"  - {sev}: {count}")

    if summary["by_rule"]:
        lines.append("- By rule:")
        for rule, count in sorted(summary["by_rule"].items(), key=lambda x: x[0]):
            lines.append(f"  - {rule}: {count}")

    lines.append("")
    lines.append("## Detailed Findings")
    if not findings:
        lines.append("No suspicious activity detected.")
        return "\n".join(lines)

    for idx, f in enumerate(findings, start=1):
        lines.append(f"### {idx}. {f.get('rule')}")
        lines.append(f"- Severity: {f.get('severity')}")
        if f.get("ip"):
            lines.append(f"- IP: {f.get('ip')}")
        if f.get("path"):
            lines.append(f"- Path: {f.get('path')}")
        if f.get("window_start"):
            lines.append(f"- Window start: {f.get('window_start')}")
        if f.get("failures"):
            lines.append(f"- Failures: {f.get('failures')}")
        if f.get("paths"):
            lines.append(f"- Unique paths: {f.get('paths')}")
        lines.append(f"- Evidence: {f.get('evidence')}")
        lines.append("")

    return "\n".join(lines)


