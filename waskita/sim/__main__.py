"""CLI simulator: kirim skenario ke Waskita mana pun.

    python -m waskita.sim --list
    python -m waskita.sim bruteforce --to 192.168.56.200:5514
    python -m waskita.sim normal --to 127.0.0.1:5514 --seconds 120
"""
from __future__ import annotations

import argparse
import asyncio

from .runner import SyslogSender
from .scenarios import SCENARIOS, attacker_ip, normal_traffic


async def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m waskita.sim")
    ap.add_argument("scenario", nargs="?", help="kunci skenario, atau 'normal'")
    ap.add_argument("--to", default="127.0.0.1:5514", help="host:port syslog Waskita")
    ap.add_argument("--ip", help="IP sumber palsu (default: acak)")
    ap.add_argument("--seconds", type=float, default=60, help="durasi untuk skenario 'normal'")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    if args.list or not args.scenario:
        print("normal               trafik normal (pakai --seconds)")
        for s in SCENARIOS.values():
            print(f"{s.key:<20} {s.kind:<9} {s.name}")
        return

    host, _, port = args.to.rpartition(":")
    sender = SyslogSender(host, int(port))
    count = 0

    async def send(line: str) -> None:
        nonlocal count
        await sender.send(line)
        count += 1

    if args.scenario == "normal":
        stop = asyncio.Event()
        task = asyncio.create_task(normal_traffic(send, stop))
        await asyncio.sleep(args.seconds)
        stop.set()
        task.cancel()
    else:
        sc = SCENARIOS[args.scenario]
        ip = args.ip or (None if sc.uses_known_ip else attacker_ip())
        print(f"Menjalankan {sc.name} dari {ip or 'IP pengguna dikenal'} ke {args.to}")
        await (sc.run(send, ip) if ip else sc.run(send))
    await sender.close()
    print(f"Selesai: {count} baris terkirim.")


if __name__ == "__main__":
    asyncio.run(main())
