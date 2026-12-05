"""python -m waskita replay|live|web"""
import argparse
import os
import subprocess
import sys
import time

from .engine import Engine, connect
from .parse import parse

LIVE_CMD = ["ssh", "-o", "ServerAliveInterval=30", "mc",
            "tail -n0 -F /var/log/auth.log /var/log/nginx/access.log"]


def run(engine, lines, year=None, flush_every=500):
    for i, line in enumerate(lines, 1):
        e = parse(line, year)
        if e:
            engine.feed(e)
        if i % flush_every == 0:
            engine.flush()
    engine.flush()


def main(argv=None):
    p = argparse.ArgumentParser(prog="waskita")
    p.add_argument("--db", default="waskita.db")
    p.add_argument("--rule", default="murphy", choices=["dempster", "yager", "murphy"])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("replay", help="proses file log yang sudah direkam")
    r.add_argument("files", nargs="+")
    r.add_argument("--year", type=int)
    r.add_argument("--reset", action="store_true", help="hapus database dulu")
    sub.add_parser("live", help="tarik log VPS lewat ssh tail -F")
    w = sub.add_parser("web", help="dashboard")
    w.add_argument("--port", type=int, default=9999)
    a = p.parse_args(argv)

    if a.cmd == "web":
        import uvicorn
        os.environ["WASKITA_DB"] = a.db
        uvicorn.run("waskita.web:app", host="127.0.0.1", port=a.port)
        return
    if a.cmd == "replay" and a.reset and os.path.exists(a.db):
        os.remove(a.db)
    eng = Engine(connect(a.db), a.rule)
    if a.cmd == "replay":
        # urutkan semua baris per waktu agar SSH & web tercampur benar
        lines = []
        for f in a.files:
            with open(f, errors="replace") as fh:
                lines += [(e["ts"], ln) for ln in fh if (e := parse(ln, a.year))]
        lines.sort(key=lambda t: t[0])
        t0 = time.time()
        run(eng, (ln for _, ln in lines), a.year)
        n = eng.db.execute("SELECT count(*) FROM incidents").fetchone()[0]
        print(f"{len(lines)} event, {n} insiden, {time.time() - t0:.1f} dtk")
        return
    while True:  # live: sambung ulang bila ssh putus
        proc = subprocess.Popen(LIVE_CMD, stdout=subprocess.PIPE, text=True, errors="replace")
        print("live: membaca log VPS...", file=sys.stderr)
        run(eng, proc.stdout, flush_every=1)
        print("ssh putus, sambung ulang 5 dtk", file=sys.stderr)
        time.sleep(5)


if __name__ == "__main__":
    main()
