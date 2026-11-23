"""Dempster-Shafer engine.

Frame Θ_IP = {N, R, B, C, W, D}. Setiap subset disimpan sebagai bitmask 6 bit,
fungsi massa adalah dict[int, float] yang hanya menyimpan focal element.
"""
from __future__ import annotations

N, R, B, C, W, D = 1, 2, 4, 8, 16, 32
THETA = 63
ATTACK = THETA & ~N
ORDER = ["N", "R", "B", "C", "W", "D"]
ATTACK_ORDER = ["R", "B", "C", "W", "D"]
BIT = {"N": N, "R": R, "B": B, "C": C, "W": W, "D": D}
NAME = {
    "N": "Normal",
    "R": "Recon",
    "B": "Brute Force",
    "C": "Compromise",
    "W": "Web Attack",
    "D": "DoS",
}
VARIANTS = ("dempster", "yager", "murphy")
S_CAP = 0.95

Mass = dict[int, float]


class TotalConflict(Exception):
    """Konflik K = 1: bukti saling meniadakan sepenuhnya."""


def mask(letters: str) -> int:
    out = 0
    for ch in letters:
        out |= BIT[ch]
    return out


def letters(m: int) -> str:
    if m == THETA:
        return "Θ"
    if m == 0:
        return "∅"
    return ",".join(k for k in ORDER if m & BIT[k])


def popcount(x: int) -> int:
    return bin(x).count("1")


def simple(focal: int, s: float) -> Mass:
    """Simple support function: m(A) = s, m(Θ) = 1 - s, dengan 0 < s ≤ 0,95."""
    s = min(max(s, 0.0), S_CAP)
    if focal == THETA or s == 0.0:
        return {THETA: 1.0}
    return {focal: s, THETA: 1.0 - s}


def discount(m: Mass, alpha: float) -> Mass:
    """Shafer discounting: massa dipindah ke Θ sebanyak 1 - alpha."""
    out = {A: alpha * v for A, v in m.items() if A != THETA}
    out[THETA] = 1.0 - alpha + alpha * m.get(THETA, 0.0)
    return out


def _conjunctive(m1: Mass, m2: Mass) -> Mass:
    out: Mass = {}
    for a, va in m1.items():
        for b, vb in m2.items():
            k = a & b
            out[k] = out.get(k, 0.0) + va * vb
    return out


def dempster(m1: Mass, m2: Mass) -> tuple[Mass, float]:
    c = _conjunctive(m1, m2)
    k = c.pop(0, 0.0)
    if 1.0 - k < 1e-12:
        raise TotalConflict
    return {A: v / (1.0 - k) for A, v in c.items()}, k


def yager(m1: Mass, m2: Mass) -> tuple[Mass, float]:
    c = _conjunctive(m1, m2)
    k = c.pop(0, 0.0)
    c[THETA] = c.get(THETA, 0.0) + k
    return c, k


def average(ms: list[Mass]) -> Mass:
    keys: set[int] = set()
    for m in ms:
        keys.update(m)
    n = len(ms)
    return {A: sum(m.get(A, 0.0) for m in ms) / n for A in keys}


def _clean(m: Mass) -> Mass:
    return {A: v for A, v in m.items() if v > 1e-12}


def combine(ms: list[Mass], variant: str = "dempster") -> tuple[Mass, float]:
    """Gabungkan daftar massa. Mengembalikan (massa, konflik total K).

    K total = 1 - Π(1 - K_i) dari setiap langkah kombinasi.
    Untuk Yager, urutan daftar menentukan hasil (pemanggil mengurutkan per t_obs).
    """
    if not ms:
        return {THETA: 1.0}, 0.0
    if len(ms) == 1:
        return dict(ms[0]), 0.0
    keep = 1.0
    if variant == "murphy":
        avg = average(ms)
        acc = avg
        for _ in range(len(ms) - 1):
            acc, k = dempster(acc, avg)
            keep *= 1.0 - k
        return _clean(acc), 1.0 - keep
    rule = yager if variant == "yager" else dempster
    acc = ms[0]
    for m in ms[1:]:
        acc, k = rule(acc, m)
        keep *= 1.0 - k
    return _clean(acc), 1.0 - keep


def bel(m: Mass, a: int) -> float:
    return sum(v for x, v in m.items() if x and (x & ~a) == 0)


def pl(m: Mass, a: int) -> float:
    return sum(v for x, v in m.items() if x & a)


def betp(m: Mass, bit: int) -> float:
    total = sum(v for x, v in m.items() if x)
    if total <= 0:
        return 0.0
    return sum(v / popcount(x) for x, v in m.items() if x & bit) / total


def measures(m: Mass) -> dict[str, dict[str, float]]:
    return {
        k: {"bel": bel(m, BIT[k]), "pl": pl(m, BIT[k]), "betp": betp(m, BIT[k])}
        for k in ORDER
    }
