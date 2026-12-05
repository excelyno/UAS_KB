"""Dempster-Shafer: massa, discounting, 3 aturan kombinasi, Bel/Pl/BetP.

Massa = dict[frozenset, float]. Himpunan fokus berisi kode kelas.
"""
from functools import reduce

CLASSES = ("N", "R", "BF", "C", "W", "D")
THETA = frozenset(CLASSES)
ATTACK = THETA - {"N"}
NAMES = {"N": "Normal", "R": "Recon", "BF": "Brute Force", "C": "Compromise",
         "W": "Web Attack", "D": "DoS"}


def mass(focal, m, theta=THETA):
    """Satu bukti: m(A)=m, sisanya ke Θ."""
    return {frozenset(focal): m, theta: 1 - m} if m < 1 else {frozenset(focal): 1.0}


def discount(m, alpha, theta=THETA):
    out = {A: alpha * v for A, v in m.items() if A != theta}
    out[theta] = 1 - alpha + alpha * m.get(theta, 0)
    return out


def conjunctive(m1, m2):
    """q(A) = Σ_{B∩C=A} m1(B)m2(C); kunci frozenset() = konflik K."""
    q = {}
    for B, x in m1.items():
        for C, y in m2.items():
            A = B & C
            q[A] = q.get(A, 0) + x * y
    return q


def _normalize(q):
    K = q.pop(frozenset(), 0)
    if K >= 1 - 1e-12:
        raise ValueError("konflik total (K=1), Dempster tidak terdefinisi")
    return {A: v / (1 - K) for A, v in q.items()}, K


def dempster(ms):
    """Kombinasi berurutan. Kembalikan (massa, K_total)."""
    q = reduce(conjunctive, ms)
    return _normalize(q)


def yager(ms, theta=THETA):
    q = reduce(conjunctive, ms)
    K = q.pop(frozenset(), 0)
    q[theta] = q.get(theta, 0) + K
    return q, K


def murphy(ms):
    """Rata-rata massa, lalu ⊕ dengan dirinya n-1 kali. K = konflik langkah terakhir."""
    n = len(ms)
    avg = {}
    for m in ms:
        for A, v in m.items():
            avg[A] = avg.get(A, 0) + v / n
    res, K = dict(avg), 0.0
    for _ in range(n - 1):
        res, K = _normalize(conjunctive(res, avg))
    return res, K


RULES = {"dempster": dempster, "yager": yager, "murphy": murphy}


def combine(ms, rule):
    if not ms:
        return {THETA: 1.0}, 0.0
    try:
        return RULES[rule](ms)
    except ValueError:  # K=1: tidak ada keputusan, anggap tidak tahu
        return {THETA: 1.0}, 1.0


def bel(m, A):
    return sum(v for B, v in m.items() if B and B <= A)


def pl(m, A):
    return sum(v for B, v in m.items() if B & A)


def betp(m, x):
    return sum(v / len(B) for B, v in m.items() if x in B)


def summary(m, K):
    """Ringkasan siap tampil."""
    bp = {c: betp(m, c) for c in CLASSES}
    attack = {c: bp[c] for c in ATTACK}
    top = max(attack, key=attack.get)
    return {"K": K, "bel_attack": bel(m, ATTACK), "betp": bp, "top": top,
            "masses": sorted(((sorted(A), v) for A, v in m.items()),
                             key=lambda t: -t[1])}
