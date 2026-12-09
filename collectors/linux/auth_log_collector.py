"""Poll an authorized Linux authentication log and send new SSH auth events."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import time
from typing import Any

from collectors.common.client import CollectorClient, CollectorTransportError

_FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)")
_SUCCESS = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from ([0-9a-fA-F:.]+)")
_SYSLOG_PREFIX = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$")
_MONTHS = {name: index for index, name in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _event_from_line(line: bytes, hostname: str, inode: int, offset: int) -> dict[str, Any] | None:
    decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
    prefix = _SYSLOG_PREFIX.match(decoded)
    if not prefix:
        return None
    month, day, clock, message = prefix.groups()
    match = _FAILED.search(message)
    if match:
        username, source_ip = match.groups()
        event_type, severity = "failed_login", "medium"
    else:
        match = _SUCCESS.search(message)
        if not match:
            return None
        username, source_ip = match.groups()
        event_type, severity = "successful_login", "low"

    now = datetime.now().astimezone()
    timestamp = datetime.strptime(
        f"{now.year} {month} {day} {clock}", "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=now.tzinfo)
    if timestamp - now > timedelta(days=1):
        timestamp = timestamp.replace(year=timestamp.year - 1)
    event_id = "linux-" + hashlib.sha256(f"{inode}:{offset}".encode()).hexdigest()
    return {
        "event_id": event_id,
        "timestamp": timestamp.astimezone(timezone.utc).isoformat(),
        "hostname": hostname,
        "host_id": hostname,
        "username": username[:256],
        "source": "linux_auth",
        "category": "authentication",
        "event_type": event_type,
        "source_ip": source_ip,
        "severity": severity,
        "raw_event": {"message": decoded, "collector": "blacksignal-linux-auth"},
        "tags": ["linux", "openssh", "authentication"],
        "simulated": False,
    }


def _state_path() -> Path:
    state_root = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return state_root / "blacksignal" / "linux-auth.json"


def _write_state(path: Path, file_path: Path, inode: int, offset: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps({"file": str(file_path), "inode": inode, "offset": offset}),
        encoding="utf-8",
    )
    temporary.replace(path)


def poll_once(log_path: Path, state_path: Path, client: CollectorClient, from_beginning: bool = False) -> int:
    """Read complete new lines, send matching events, then durably checkpoint the offset."""

    stat = log_path.stat()
    inode = int(stat.st_ino)
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = {}
        same_file = state.get("file") == str(log_path)
        offset = int(state.get("offset", 0)) if same_file and state.get("inode") == inode else 0
    else:
        offset = 0 if from_beginning else stat.st_size
        if offset:
            print("No collector state found; starting at the current end of the authentication log.")

    hostname = socket.gethostname().lower()
    sent = 0
    events: list[dict[str, Any]] = []
    next_offset = offset
    with log_path.open("rb") as source:
        source.seek(offset)
        while True:
            line_start = source.tell()
            line = source.readline()
            if not line:
                break
            if not line.endswith(b"\n"):
                next_offset = line_start
                break
            line_end = source.tell()
            event = _event_from_line(line, hostname, inode, line_start)
            if event:
                events.append(event)
            next_offset = line_end
            if len(events) >= 100:
                result = client.send_events(events)
                sent += result.get("accepted", 0)
                print(f"Accepted {result.get('accepted', 0)} events; duplicates {result.get('duplicates', 0)}.")
                events = []

    if events:
        result = client.send_events(events)
        sent += result.get("accepted", 0)
        print(f"Accepted {result.get('accepted', 0)} events; duplicates {result.get('duplicates', 0)}.")
    _write_state(state_path, log_path, inode, next_offset)
    return sent


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect new SSH authentication events from an authorized Linux system.")
    parser.add_argument("--log", type=Path, default=Path(os.environ.get("BLACKSIGNAL_AUTH_LOG_PATH", "/var/log/auth.log")))
    parser.add_argument("--state", type=Path, default=None)
    parser.add_argument("--poll-seconds", type=int, default=15)
    parser.add_argument("--once", action="store_true", help="Read once and exit")
    parser.add_argument("--from-beginning", action="store_true", help="Read existing file contents on first run")
    args = parser.parse_args()
    state_path = args.state or _state_path()
    try:
        client = CollectorClient()
        if args.once:
            poll_once(args.log, state_path, client, args.from_beginning)
            return 0
        while True:
            try:
                poll_once(args.log, state_path, client, args.from_beginning)
            except FileNotFoundError:
                print("Authentication log is not available; check BLACKSIGNAL_AUTH_LOG_PATH.")
            except CollectorTransportError as exc:
                print(f"Collector delivery failed ({type(exc).__name__}); source offset was not advanced.")
            time.sleep(max(args.poll_seconds, 5))
    except (CollectorTransportError, OSError) as exc:
        print(f"Collector could not start ({type(exc).__name__}).")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
