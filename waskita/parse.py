"""Baris log mentah (OpenSSH auth.log / nginx combined) → event seragam (dict)."""
import re
from datetime import datetime, timezone

_SYSLOG = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) ([\w.-]+)(?:\[(\d+)\])?: (.*)$")
_NGINX = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) \S+ "[^"]*" "([^"]*)"')
_IP = r"(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)"
_SSH = [
    ("fail", re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(\S+) from {_IP}")),
    ("invalid", re.compile(rf"Invalid user (\S*) from {_IP}")),
    ("accept", re.compile(rf"Accepted \S+ for (\S+) from {_IP}")),
    ("preauth", re.compile(rf"(?:Connection closed|Disconnected) by (?:(?:invalid|authenticating) user (\S*) )?{_IP} port \d+ \[preauth\]")),
    ("scan", re.compile(rf"(?:Did not receive identification string|banner exchange: Connection from|Unable to negotiate with)\D*?()({_IP[1:-1]})")),
]
_SUDO = re.compile(r"^\s*(\S+) : .*COMMAND=(.*)$")


def _syslog_ts(s, year):
    if s[0].isdigit():
        return datetime.fromisoformat(s).timestamp()
    # shortcut: auth.log tanpa tahun & dianggap UTC (VPS = UTC); ganti bila TZ VPS berubah
    return datetime.strptime(f"{year} {s}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def parse(line, year=None):
    line = line.rstrip("\n")
    m = _NGINX.match(line)
    if m:
        ip, ts, req, status, ua = m.groups()
        parts = req.split(" ")
        return {"ts": datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").timestamp(), "source": "web",
                "src": ip, "kind": "http", "method": parts[0] if len(parts) > 1 else "",
                "path": parts[1] if len(parts) > 1 else req, "status": int(status), "ua": ua}
    m = _SYSLOG.match(line)
    if not m:
        return None
    ts, _host, prog, pid, msg = m.groups()
    ts = _syslog_ts(ts, year or datetime.now(timezone.utc).year)
    if prog == "sshd":
        for kind, rx in _SSH:
            r = rx.search(msg)
            if r:
                return {"ts": ts, "source": "ssh", "kind": kind, "user": r.group(1) or "",
                        "src": r.group(2), "pid": pid}
    elif prog == "sudo":
        r = _SUDO.match(msg)
        if r:
            return {"ts": ts, "source": "ssh", "kind": "sudo", "user": r.group(1),
                    "cmd": r.group(2), "src": None}
    return None
