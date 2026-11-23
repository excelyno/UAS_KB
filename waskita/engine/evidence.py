"""Ekstraksi bukti: satu bukti = satu jenis indikator x satu IP x satu jendela waktu."""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable

from ..config import THRESHOLDS
from .parse import Event

SCANNER_UA = re.compile(r"nikto|sqlmap|gobuster|nmap|masscan|dirbuster|wpscan|zgrab|nuclei|ffuf|wfuzz")
SENSITIVE = re.compile(
    r"^/(?:\.env|\.git(?:/|$)|phpmyadmin|wp-admin|wp-login\.php|server-status|backup|\.htaccess|config\.php|admin\.php)"
)
SQLI = re.compile(
    r"union\s+(?:all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|sleep\s*\(|benchmark\s*\("
    r"|information_schema|'\s*--|'\s*#|;\s*drop\s+table"
)
XSS = re.compile(r"<script|onerror\s*=|onload\s*=|javascript:|<svg|<img[^>]*\son\w+\s*=|<iframe")
LFI = re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|php://filter|php://input|file://|/proc/self")
LOGIN_PATH = re.compile(r"login|signin|wp-login|/auth")


@dataclass(slots=True)
class Evidence:
    etype: str
    ip: str
    level: int
    value: float
    ts: float
    detail: str
    samples: list[str] = field(default_factory=list)


def level_of(etype: str, value: float) -> int:
    lv = 0
    for i, t in enumerate(THRESHOLDS[etype], 1):
        if value >= t:
            lv = i
    return lv


def _prune(dq: deque, cutoff: float) -> None:
    while dq and (dq[0][0] if isinstance(dq[0], tuple) else dq[0]) < cutoff:
        dq.popleft()


class IPState:
    __slots__ = ("fails", "invalid", "attempts", "preauth", "web10", "web60", "posts",
                 "sens", "sqli", "xss", "lfi", "scanner", "slow", "samples", "sudo")

    def __init__(self) -> None:
        self.fails: deque = deque()      # (ts, user, invalid) 30 mnt
        self.invalid: deque = deque()    # ts 10 mnt
        self.attempts: deque = deque()   # ts 10 mnt (percobaan login apa pun)
        self.preauth: deque = deque()    # ts 10 mnt
        self.web10: deque = deque()      # ts 10 dtk
        self.web60: deque = deque()      # (ts, status) 60 dtk
        self.posts: deque = deque()      # ts 60 dtk
        self.sens: deque = deque()
        self.sqli: deque = deque()
        self.xss: deque = deque()
        self.lfi: deque = deque()
        self.scanner: deque = deque()
        self.slow: deque = deque()       # ts 60 dtk
        self.sudo: deque = deque()       # ts 10 mnt
        self.samples: dict[str, deque] = defaultdict(lambda: deque(maxlen=5))


class Extractor:
    def __init__(self, is_clean: Callable[[str], bool]) -> None:
        self.ips: dict[str, IPState] = defaultdict(IPState)
        self.known_ips: dict[str, float] = {}           # ip -> waktu login sukses bersih terakhir
        self.user_session: dict[str, tuple[str, float]] = {}  # user -> (ip, ts)
        self.e5_at: dict[tuple[str, str], float] = {}   # (ip, user) -> ts E5
        self.is_clean = is_clean

    # ------------------------------------------------------------------
    def process(self, ev: Event) -> list[Evidence]:
        if ev.source == "ssh":
            return self._ssh(ev)
        return self._web(ev)

    def _emit(self, out: list[Evidence], st: IPState, etype: str, ip: str, value: float,
              ts: float, detail: str) -> None:
        lv = level_of(etype, value)
        if lv:
            out.append(Evidence(etype, ip, lv, value, ts, detail, list(st.samples[etype])))

    # ------------------------------------------------------------------
    def _ssh(self, ev: Event) -> list[Evidence]:
        out: list[Evidence] = []
        t = ev.ts
        if ev.action == "sudo_cmd":
            sess = self.user_session.get(ev.user or "")
            if not sess or t - sess[1] > 86400:
                return out
            ip = sess[0]
            ev.src_ip = ip
            st = self.ips[ip]
            st.sudo.append(t)
            _prune(st.sudo, t - 600)
            st.samples["E6"].append(ev.raw)
            e5 = self.e5_at.get((ip, ev.user or ""))
            if e5 is not None and 0 <= t - e5 <= 600:
                self._emit(out, st, "E6", ip, len(st.sudo), t, f"{len(st.sudo)} perintah sudo setelah login mencurigakan")
            return out

        ip = ev.src_ip
        if not ip:
            return out
        st = self.ips[ip]
        a = ev.action
        if a == "auth_fail":
            st.fails.append((t, ev.user, ev.invalid))
            st.attempts.append(t)
            if ev.invalid:
                st.invalid.append(t)
            _prune(st.fails, t - 1800)
            _prune(st.attempts, t - 600)
            _prune(st.invalid, t - 600)
            for e in ("E1", "E2", "E3"):
                st.samples[e].append(ev.raw)
            n60 = sum(1 for f in st.fails if f[0] >= t - 60)
            self._emit(out, st, "E1", ip, n60, t, f"{n60} login gagal dalam 60 detik")
            recent = [f for f in st.fails if f[0] >= t - 600]
            users = {f[1] for f in recent}
            self._emit(out, st, "E2", ip, len(users), t, f"{len(users)} username berbeda gagal dalam 10 menit")
            tries = max(len(recent), len(st.invalid))
            if tries >= 5:
                ratio = len(st.invalid) / tries
                self._emit(out, st, "E3", ip, ratio, t, f"{ratio:.0%} percobaan memakai username tidak valid")
        elif a == "invalid_user":
            st.attempts.append(t)
            _prune(st.attempts, t - 600)
            st.samples["E3"].append(ev.raw)
        elif a in ("preauth_close", "no_ident", "bad_banner"):
            st.preauth.append(t)
            _prune(st.preauth, t - 600)
            _prune(st.attempts, t - 600)
            st.samples["E4"].append(ev.raw)
            if not st.attempts:
                n = len(st.preauth)
                self._emit(out, st, "E4", ip, n, t, f"{n} koneksi SSH tanpa percobaan login dalam 10 menit")
        elif a == "auth_success":
            user = ev.user or ""
            _prune(st.fails, t - 1800)
            n30 = len(st.fails)
            st.samples["E5"].append(ev.raw)
            st.samples["N1"].append(ev.raw)
            st.samples["N2"].append(ev.raw)
            if n30 >= THRESHOLDS["E5"][0]:
                self.e5_at[(ip, user)] = t
                self._emit(out, st, "E5", ip, n30, t, f"login sukses sebagai {user} setelah {n30} gagal")
            fails10 = [f for f in st.fails if f[0] >= t - 600]
            mine = [f for f in fails10 if f[1] == user and not f[2]]
            if 1 <= len(mine) <= 4 and len(fails10) == len(mine):
                out.append(Evidence("N2", ip, 1, len(mine), t,
                                    f"{len(mine)} kali salah password untuk {user}, lalu berhasil",
                                    list(st.samples["N2"])))
            known = self.known_ips.get(ip)
            if known is not None and t - known <= 7 * 86400:
                out.append(Evidence("N1", ip, 1, 1, t, "IP ini pernah login sukses tanpa tanda serangan",
                                    list(st.samples["N1"])))
            if self.is_clean(ip) and n30 < THRESHOLDS["E5"][0]:
                self.known_ips[ip] = t
            self.user_session[user] = (ip, t)
        return out

    # ------------------------------------------------------------------
    def _web(self, ev: Event) -> list[Evidence]:
        out: list[Evidence] = []
        ip = ev.src_ip
        if not ip:
            return out
        st = self.ips[ip]
        t = ev.ts
        if ev.action == "slow":
            st.slow.append(t)
            _prune(st.slow, t - 60)
            st.samples["E15"].append(ev.raw)
            self._emit(out, st, "E15", ip, len(st.slow), t, f"{len(st.slow)} koneksi lambat dalam 60 detik")
            return out

        st.web10.append(t)
        _prune(st.web10, t - 10)
        st.web60.append((t, ev.status or 0))
        _prune(st.web60, t - 60)
        st.samples["E14"].append(ev.raw)
        n10 = len(st.web10)
        self._emit(out, st, "E14", ip, n10, t, f"{n10} request dalam 10 detik ({n10 / 10:.0f}/detik)")

        if ev.status == 404:
            st.samples["E7"].append(ev.raw)
        n404 = sum(1 for _, s in st.web60 if s == 404)
        n4xx = sum(1 for _, s in st.web60 if 400 <= s < 500)
        ratio = n4xx / len(st.web60)
        if n404 >= THRESHOLDS["E7"][1] or (n404 >= THRESHOLDS["E7"][0] and ratio >= 0.5):
            self._emit(out, st, "E7", ip, n404, t, f"{n404} respons 404 dalam 60 detik ({ratio:.0%} 4xx)")

        if ev.method == "POST" and ev.path and LOGIN_PATH.search(ev.path):
            st.posts.append(t)
            _prune(st.posts, t - 60)
            st.samples["E13"].append(ev.raw)
            self._emit(out, st, "E13", ip, len(st.posts), t, f"{len(st.posts)} POST ke halaman login dalam 60 detik")

        if (ev.req_time is not None and ev.req_time > 30) or ev.status == 408:
            st.slow.append(t)
            _prune(st.slow, t - 60)
            st.samples["E15"].append(ev.raw)
            self._emit(out, st, "E15", ip, len(st.slow), t, f"{len(st.slow)} koneksi lambat dalam 60 detik")

        target = (ev.path or "") + ("?" + ev.query if ev.query else "")
        checks = (
            ("E8", st.scanner, SCANNER_UA.search((ev.ua or "").lower()), "request ber-user-agent scanner"),
            ("E9", st.sens, SENSITIVE.search(ev.path or ""), "akses ke path sensitif"),
            ("E10", st.sqli, SQLI.search(target), "request berisi pola SQL injection"),
            ("E11", st.xss, XSS.search(target), "request berisi pola XSS"),
            ("E12", st.lfi, LFI.search(target), "request berisi pola path traversal/LFI"),
        )
        for etype, dq, hit, label in checks:
            if hit:
                dq.append(t)
                st.samples[etype].append(ev.raw)
            _prune(dq, t - 600)
            if hit:
                self._emit(out, st, etype, ip, len(dq), t, f"{len(dq)} {label} dalam 10 menit")
        return out
