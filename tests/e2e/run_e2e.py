"""Uji end-to-end: simulator -> TCP 5514 -> Waskita -> snapshot insiden (3 varian).

Pemakaian (Waskita harus sudah jalan):
    python tests/e2e/run_e2e.py --out snapshot.json
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.parse
import urllib.request

# IP ditetapkan manual supaya setiap insiden bisa dicocokkan dengan skenarionya.
PLAN = [
    # (skenario, ip, kelas yang diharapkan)
    ("recon_ssh", "192.168.56.111", "R"),
    ("recon_web", "192.168.56.112", "R"),
    ("bruteforce", "192.168.56.113", "B"),
    ("spraying", "192.168.56.114", "B"),
    ("compromise", "192.168.56.115", "C"),
    ("sqli", "192.168.56.116", "W"),
    ("xss", "192.168.56.117", "W"),
    ("lfi", "192.168.56.118", "W"),
    ("web_login", "192.168.56.119", "B"),
    ("dos", "192.168.56.120", "D"),
    ("forgot_password", "192.168.56.53", "N"),
    ("union_search", "192.168.56.54", "N"),
]


def call(base: str, path: str, data: dict | None = None):
    req = urllib.request.Request(base + path, method="POST" if data is not None else "GET",
                                 data=urllib.parse.urlencode(data).encode() if data is not None else None)
    try:
        with urllib.request.urlopen(req) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        if e.code in (302, 303):
            return None
        raise
    return json.loads(body) if body[:1] in (b"{", b"[") else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--out", required=True)
    ap.add_argument("--wait", type=float, default=100.0, help="detik menunggu skenario selesai")
    a = ap.parse_args()
    b = a.base

    call(b, "/model/varian", {"variant": "dempster"})
    call(b, "/simulator/background", {"on": "1"})
    time.sleep(4)  # trafik normal mencatat login pengguna (IP dikenal, N1)
    started = time.time()
    for key, ip, _ in PLAN:
        call(b, "/simulator/start", {"scenario": key, "ip": ip})
        time.sleep(0.3)
    time.sleep(a.wait)
    call(b, "/simulator/background", {"on": "0"})
    time.sleep(1.5)

    snap = {"started": started, "plan": PLAN, "variants": {}}
    for v in ("dempster", "yager", "murphy"):
        call(b, "/model/varian", {"variant": v})
        rows = []
        for tab in ("aktif", "pantau", "ditutup"):
            for r in call(b, f"/api/incidents?tab={tab}"):
                rows.append(call(b, f"/api/incidents/{r['id']}"))
        snap["variants"][v] = rows
    call(b, "/model/varian", {"variant": "dempster"})
    snap["stats"] = call(b, "/api/stats")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, indent=1)
    print("snapshot:", a.out, {v: len(r) for v, r in snap["variants"].items()})


if __name__ == "__main__":
    main()
