"""Filter Jinja untuk format angka dan waktu dalam bahasa Indonesia."""
from __future__ import annotations

import time

LABELS = {"ack": "Sudah dilihat", "tp": "Serangan nyata", "fp": "Alarm palsu"}


def num(x, digits: int = 2) -> str:
    if x is None:
        return "–"
    return f"{x:,.{digits}f}".replace(",", " ").replace(".", ",")


def integer(x) -> str:
    return f"{int(x):,}".replace(",", ".")


def clock(ts) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "–"


def hhmm(ts) -> str:
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "–"


def dur(seconds) -> str:
    s = int(max(0, seconds or 0))
    if s < 60:
        return f"{s} dtk"
    if s < 3600:
        return f"{s // 60} mnt"
    if s < 86400:
        return f"{s // 3600} jam {s % 3600 // 60} mnt"
    return f"{s // 86400} hari"


def ago(ts, now=None) -> str:
    if not ts:
        return "–"
    now = now or time.time()
    d = now - ts
    if d < 5:
        return "baru saja"
    return dur(d) + " lalu"


def register(env) -> None:
    env.filters.update(num=num, integer=integer, clock=clock, hhmm=hhmm, dur=dur, ago=ago)
    env.globals["LABELS"] = LABELS
