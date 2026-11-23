"""Parser log: syslog (RFC 5424, ISO, BSD) berisi OpenSSH, sudo, dan Nginx.

Semua regex pesan dijangkarkan ke akhir baris (`$`), sehingga username atau
path yang berisi teks "from <ip> port ..." tidak bisa memalsukan IP sumber.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote, unquote_plus

MAX_LINE = 16_384
CAP = {"user": 64, "path": 2048, "query": 2048, "ua": 512}


@dataclass(slots=True)
class Event:
    ts: float
    host: str
    source: str  # "ssh" | "web"
    action: str
    raw: str
    src_ip: str | None = None
    user: str | None = None
    invalid: bool = False
    auth_method: str | None = None
    method: str | None = None
    path: str | None = None
    query: str | None = None
    status: int | None = None
    bytes: int | None = None
    req_time: float | None = None
    ua: str | None = None
    cmd: str | None = None
    flags: list[str] = field(default_factory=list)


# ---------- header syslog ----------
PRI = re.compile(r"^<(\d{1,3})>")
RFC5424 = re.compile(
    r"^1 (?P<ts>\S+) (?P<host>\S+) (?P<tag>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[[^\]]*\])+) ?(?P<msg>.*)$"
)
ISO_HDR = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) "
    r"(?P<host>\S+) (?P<tag>[^\s\[:]+)(?:\[\d+\])?: ?(?P<msg>.*)$"
)
BSD_HDR = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) "
    r"(?P<tag>[^\s\[:]+)(?:\[\d+\])?: ?(?P<msg>.*)$"
)

# ---------- pesan sshd ----------
IP = r"(?P<ip>[0-9a-fA-F:.]+)"
SSH_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("auth_fail", re.compile(
        r"^Failed (?:password|publickey|none) for (?P<inv>invalid user )?(?P<user>.*?) from "
        + IP + r" port \d+(?: ssh2)?$")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>.*?) from " + IP + r"(?: port \d+)?$")),
    ("auth_success", re.compile(
        r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from "
        + IP + r" port \d+(?: ssh2)?(?:: .*)?$")),
    ("preauth_close", re.compile(
        r"^Connection (?:closed|reset) by (?:(?:authenticating|invalid) user (?P<user>\S+) )?"
        + IP + r" port \d+ \[preauth\]$")),
    ("no_ident", re.compile(r"^Did not receive identification string from " + IP + r"(?: port \d+)?$")),
    ("bad_banner", re.compile(
        r"^banner exchange: Connection from " + IP + r" port \d+: invalid format$")),
    ("session_open", re.compile(
        r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by .*)?$")),
]
SUDO_CMD = re.compile(r"^\s*(?P<user>[\w.@-]{1,64}) : .*COMMAND=(?P<cmd>.+)$")

# ---------- nginx ----------
NGINX = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) - (?P<ruser>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"(?: (?P<rt>[\d.]+))?$'
)
NGINX_ERR = re.compile(r"(?:client timed out|upstream timed out).*?, client: " + IP + r",")
REQUEST = re.compile(r"^(?P<method>[A-Z]{3,10}) (?P<target>\S+) HTTP/\d(?:\.\d)?$")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _iso(ts: str) -> float | None:
    try:
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


def _bsd(ts: str, now: float) -> float | None:
    try:
        mon, day, hms = ts.split()
        year = time.localtime(now).tm_year
        dt = datetime(year, MONTHS[mon], int(day), *map(int, hms.split(":")))
        t = dt.timestamp()  # zona waktu lokal Waskita
        if t - now > 86400:  # log Desember dibaca bulan Januari
            t = dt.replace(year=year - 1).timestamp()
        return t
    except (KeyError, ValueError):
        return None


def _clf(ts: str) -> float | None:
    try:
        return datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return _iso(ts)


def _cap(value: str | None, key: str, flags: list[str]) -> str | None:
    if value is None:
        return None
    limit = CAP[key]
    if len(value) > limit:
        flags.append(f"{key}_truncated")
        return value[:limit]
    return value


def _norm_path(p: str) -> str:
    p = unquote(unquote(p)).lower()
    while "//" in p:
        p = p.replace("//", "/")
    return p


def has_control_chars(s: str) -> bool:
    return any(ord(ch) < 32 and ch != "\t" for ch in s)


def parse_line(line: str, now: float | None = None, default_host: str = "unknown"
               ) -> tuple[Event | None, str]:
    """Ubah satu baris menjadi Event.

    Status: "ok", "ignored" (baris sah tapi bukan pola yang dipakai), atau kode galat.
    """
    now = time.time() if now is None else now
    line = line.rstrip("\r\n")
    if not line.strip():
        return None, "ignored"
    if len(line) > MAX_LINE:
        return None, "too_long"
    if has_control_chars(line):
        return None, "control_char"

    rest = line
    pm = PRI.match(rest)
    if pm:
        rest = rest[pm.end():]

    ts = None
    host = default_host
    tag = None
    msg = rest
    m = RFC5424.match(rest)
    if m:
        ts, host, tag, msg = _iso(m["ts"]), m["host"], m["tag"], m["msg"]
    else:
        m = ISO_HDR.match(rest) or BSD_HDR.match(rest)
        if m:
            raw_ts = m["ts"]
            ts = _iso(raw_ts) if raw_ts[0].isdigit() else _bsd(raw_ts, now)
            host, tag, msg = m["host"], m["tag"], m["msg"]
    msg = msg.lstrip("\ufeff")

    if tag is None:
        # Tanpa header syslog: anggap baris access.log mentah (mode file).
        return _parse_nginx(msg, line, host, now, None)
    tag_l = tag.lower()
    if tag_l in ("sshd", "sshd-session"):
        return _parse_ssh(msg, line, host, ts or now)
    if tag_l == "sudo":
        sm = SUDO_CMD.match(msg)
        if not sm:
            return None, "ignored"
        ev = Event(ts=ts or now, host=host, source="ssh", action="sudo_cmd", raw=line,
                   user=sm["user"], cmd=sm["cmd"][:300])
        return ev, "ok"
    if tag_l.startswith("nginx") and "error" in tag_l:
        em = NGINX_ERR.search(msg)
        if not em:
            return None, "ignored"
        return Event(ts=ts or now, host=host, source="web", action="slow", raw=line,
                     src_ip=em["ip"]), "ok"
    if tag_l.startswith("nginx"):
        return _parse_nginx(msg, line, host, now, ts)
    return None, "ignored"


def _parse_ssh(msg: str, raw: str, host: str, ts: float) -> tuple[Event | None, str]:
    for action, pat in SSH_PATTERNS:
        m = pat.match(msg)
        if not m:
            continue
        flags: list[str] = []
        gd = m.groupdict()
        user = _cap(gd.get("user"), "user", flags)
        ev = Event(ts=ts, host=host, source="ssh", action=action, raw=raw,
                   src_ip=gd.get("ip"), user=user, flags=flags)
        if action == "auth_fail":
            ev.invalid = bool(gd.get("inv"))
        elif action == "invalid_user":
            ev.invalid = True
        elif action == "auth_success":
            ev.auth_method = gd.get("method")
        return ev, "ok"
    return None, "ignored"


def _parse_nginx(msg: str, raw: str, host: str, now: float, syslog_ts: float | None
                 ) -> tuple[Event | None, str]:
    m = NGINX.match(msg)
    if not m:
        return None, "unparsed"
    flags: list[str] = []
    ts = _clf(m["ts"]) or syslog_ts or now
    method = path = query = None
    rm = REQUEST.match(m["req"])
    if rm:
        method = rm["method"]
        target = rm["target"]
        p, _, q = target.partition("?")
        path = _cap(_norm_path(p), "path", flags)
        query = _cap(unquote_plus(unquote(q)).lower(), "query", flags) if q else None
    else:
        flags.append("bad_request")
        path = _cap(m["req"].lower(), "path", flags)
    rt = m["rt"]
    ev = Event(
        ts=ts, host=host, source="web", action="request", raw=raw, src_ip=m["ip"],
        method=method, path=path, query=query, status=int(m["status"]),
        bytes=0 if m["bytes"] == "-" else int(m["bytes"]),
        req_time=float(rt) if rt else None,
        ua=_cap(m["ua"], "ua", flags), flags=flags,
    )
    return ev, "ok"
