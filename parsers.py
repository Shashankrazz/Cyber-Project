"""Parsers for web server access logs."""

import re
from datetime import datetime
from typing import Dict, Iterable, Iterator, Optional

# Regex for Apache/Nginx combined log format
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) '  # remote host
    r'(?P<ident>\S+) '  # ident
    r'(?P<user>\S+) '  # user
    r'\[(?P<time>.+?)\] '  # time
    r'"(?P<request>.*?)" '  # request line
    r'(?P<status>\d{3}) '  # status
    r'(?P<size>\S+)'  # size
    r'(?: "(?P<referrer>.*?)" "(?P<agent>.*?)")?'  # optional referrer/agent
)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_request(request: str) -> Dict[str, Optional[str]]:
    """Split an HTTP request line into method, path, protocol."""
    parts = request.split()
    if len(parts) == 3:
        method, path, protocol = parts
    elif len(parts) == 2:
        method, path = parts
        protocol = None
    else:
        return {"method": None, "path": None, "protocol": None}
    return {"method": method, "path": path, "protocol": protocol}


def parse_line(line: str) -> Optional[Dict[str, object]]:
    """Parse a single access log line."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    groups = match.groupdict()
    request = parse_request(groups.get("request", ""))
    time_raw = groups.get("time", "")
    try:
        ts = datetime.strptime(time_raw, TIME_FORMAT)
    except ValueError:
        ts = None

    size = groups.get("size", "-")
    size_int = int(size) if size.isdigit() else None

    return {
        "ip": groups.get("ip"),
        "user": None if groups.get("user") == "-" else groups.get("user"),
        "time": ts,
        "status": int(groups.get("status", 0)),
        "size": size_int,
        "method": request["method"],
        "path": request["path"],
        "protocol": request["protocol"],
        "referrer": groups.get("referrer"),
        "agent": groups.get("agent"),
        "raw": line.strip(),
    }


def parse_lines(lines: Iterable[str]) -> Iterator[Dict[str, object]]:
    """Parse multiple log lines, skipping malformed ones."""
    for line in lines:
        parsed = parse_line(line)
        if parsed:
            yield parsed


