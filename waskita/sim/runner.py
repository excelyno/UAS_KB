"""Menjalankan skenario simulator dan mengirim lognya ke Waskita lewat TCP."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from .scenarios import SCENARIOS, attacker_ip, normal_traffic


@dataclass
class Run:
    id: int
    key: str
    name: str
    ip: str | None
    started: float
    lines: int = 0
    done: bool = False
    task: asyncio.Task | None = field(default=None, repr=False)


class SyslogSender:
    """Satu koneksi TCP ke port syslog Waskita, dibuka ulang kalau putus."""

    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, port
        self.writer: asyncio.StreamWriter | None = None
        self.lock = asyncio.Lock()

    async def send(self, line: str) -> None:
        async with self.lock:
            for attempt in range(2):
                try:
                    if self.writer is None or self.writer.is_closing():
                        _, self.writer = await asyncio.open_connection(self.host, self.port)
                    self.writer.write((line + "\n").encode())
                    await self.writer.drain()
                    return
                except OSError:
                    self.writer = None
                    if attempt:
                        raise
                    await asyncio.sleep(0.5)

    async def close(self) -> None:
        if self.writer:
            self.writer.close()


class SimRunner:
    def __init__(self, host: str, port: int) -> None:
        self.sender = SyslogSender(host, port)
        self.runs: list[Run] = []
        self.next_id = 1
        self.background: asyncio.Task | None = None
        self._bg_stop = asyncio.Event()
        self.background_lines = 0

    @property
    def background_on(self) -> bool:
        return self.background is not None and not self.background.done()

    async def _send_counted(self, run: Run | None, line: str) -> None:
        await self.sender.send(line)
        if run is None:
            self.background_lines += 1
        else:
            run.lines += 1

    def start(self, key: str, ip: str | None = None) -> Run | None:
        sc = SCENARIOS.get(key)
        if sc is None:
            return None
        if not ip and not sc.uses_known_ip:
            busy = {r.ip for r in self.runs if not r.done}
            ip = attacker_ip()
            while ip in busy:
                ip = attacker_ip()
        run = Run(self.next_id, key, sc.name, ip, time.time())
        self.next_id += 1

        async def go() -> None:
            send = lambda line: self._send_counted(run, line)  # noqa: E731
            try:
                if ip:
                    await sc.run(send, ip)
                else:
                    await sc.run(send)
            finally:
                run.done = True

        run.task = asyncio.create_task(go())
        self.runs.append(run)
        self.runs = self.runs[-20:]
        return run

    def stop(self, run_id: int) -> None:
        for r in self.runs:
            if r.id == run_id and r.task and not r.task.done():
                r.task.cancel()

    def set_background(self, on: bool) -> None:
        if on and not self.background_on:
            self._bg_stop = asyncio.Event()
            self.background = asyncio.create_task(
                normal_traffic(lambda line: self._send_counted(None, line), self._bg_stop))
        elif not on and self.background_on:
            self._bg_stop.set()
            self.background.cancel()

    async def shutdown(self) -> None:
        self.set_background(False)
        for r in self.runs:
            if r.task and not r.task.done():
                r.task.cancel()
        await self.sender.close()
