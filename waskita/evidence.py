"""Event → bukti. Satu bukti = satu jenis indikator per jendela waktu per kunci,
bukan satu bukti per baris log (cooldown = panjang jendela)."""
import re
from collections import defaultdict, deque

PAYLOAD = re.compile(
    r"(union(\s|%20|\+)+select|'\s*or\s*'?1|%27|<script|%3cscript|javascript:|onerror="
    r"|\.\./|%2e%2e|/etc/passwd|php://|sleep\(|benchmark\()", re.I)
SCANNER_UA = re.compile(r"nikto|sqlmap|nmap|gobuster|dirbuster|masscan|zgrab|wfuzz|ffuf|nuclei|hydra", re.I)

# indikator: (jendela detik, ambang)
RULES = {
    "ssh_fail_burst": (300, 5), "ssh_user_spray": (300, 3), "ssh_scan": (300, 3),
    "web_404_burst": (60, 15), "web_login_burst": (60, 10), "web_rate": (60, 200),
    "web_normal": (300, 5),
    "tgt_rate": (60, 600), "tgt_5xx": (60, 20), "tgt_slow": (60, 10), "tgt_many_src": (60, 20),
}
ACCEPT_LOOKBACK = 1800  # login gagal sebelum login sukses dicari 30 menit ke belakang
TARGET = "target"


class Extractor:
    def __init__(self, rules=RULES, cooldown=True):
        self.rules, self.cooldown = rules, cooldown  # cooldown=False: ablasi "satu bukti per baris log"
        self.win = defaultdict(deque)       # (key, ind) -> deque[(ts, val)]
        self.last_fire = {}                 # (key, ind) -> ts
        self.fails = defaultdict(deque)     # ip -> ts login gagal (untuk accept/sudo)
        self.login = {}                     # user -> (ts, ip, ada_gagal)

    def _push(self, key, ind, ts, val=None):
        q = self.win[key, ind]
        q.append((ts, val))
        w = self.rules[ind][0]
        while q and q[0][0] < ts - w:
            q.popleft()
        return q

    def _fire(self, out, key, ind, ts, detail, level="ip"):
        lf = self.last_fire.get((key, ind))
        cooldown = self.rules.get(ind, (300,))[0]
        if self.cooldown and lf is not None and ts - lf < cooldown:
            return
        self.last_fire[key, ind] = ts
        out.append({"ts": ts, "key": key, "level": level, "ind": ind, "detail": detail})

    def _count(self, out, key, ind, ts, val=None, distinct=False, level="ip", label=""):
        q = self._push(key, ind, ts, val)
        n = len({v for _, v in q}) if distinct else len(q)
        if n >= self.rules[ind][1]:
            self._fire(out, key, ind, ts, f"{n} {label} / {self.rules[ind][0]} dtk", level)

    def feed(self, e):
        out, ts, ip = [], e["ts"], e.get("src")
        if e["source"] == "ssh":
            k = e["kind"]
            if k in ("fail", "invalid"):
                # shortcut: "Invalid user" + "Failed password" bisa dobel hitung 1 percobaan; ambang menyerap
                self._count(out, ip, "ssh_fail_burst", ts, label="login gagal")
                self._count(out, ip, "ssh_user_spray", ts, e["user"], distinct=True, label="username beda")
                f = self.fails[ip]
                f.append(ts)
                while f and f[0] < ts - ACCEPT_LOOKBACK:
                    f.popleft()
            elif k in ("preauth", "scan"):
                self._count(out, ip, "ssh_scan", ts, label="koneksi tanpa login")
            elif k == "accept":
                f = self.fails[ip]
                while f and f[0] < ts - ACCEPT_LOOKBACK:
                    f.popleft()
                bf = len(f) >= 3
                self.login[e["user"]] = (ts, ip, bf)
                ind = "ssh_accept_after_fail" if bf else "ssh_accept_clean"
                out.append({"ts": ts, "key": ip, "level": "ip", "ind": ind,
                            "detail": f"login {e['user']} sukses setelah {len(f)} gagal"})
            elif k == "sudo":
                lg = self.login.get(e["user"])
                if lg and lg[2] and ts - lg[0] <= ACCEPT_LOOKBACK:
                    self._fire(out, lg[1], "ssh_sudo_after_bf", ts, f"sudo oleh {e['user']}: {e['cmd'][:60]}")
        else:
            st, path = e["status"], e["path"]
            if st == 404:
                self._count(out, ip, "web_404_burst", ts, label="respons 404")
            if SCANNER_UA.search(e["ua"]):
                self._fire(out, ip, "web_scanner_ua", ts, f"user-agent: {e['ua'][:60]}")
            if PAYLOAD.search(path):
                self._fire(out, ip, "web_payload", ts, f"payload: {path[:80]}")
            if e["method"] == "POST" and "login" in path.lower():
                self._count(out, ip, "web_login_burst", ts, label="POST login")
            self._count(out, ip, "web_rate", ts, label="request")
            if st < 400:
                self._count(out, ip, "web_normal", ts, label="request sukses")
            self._count(out, TARGET, "tgt_rate", ts, level="target", label="request ke server")
            self._count(out, TARGET, "tgt_many_src", ts, ip, distinct=True, level="target", label="IP sumber")
            if st >= 500:
                self._count(out, TARGET, "tgt_5xx", ts, level="target", label="error 5xx")
            if st == 408:
                self._count(out, TARGET, "tgt_slow", ts, level="target", label="timeout 408")
        return out
