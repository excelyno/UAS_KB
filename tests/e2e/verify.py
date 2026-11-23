"""Hitung ulang setiap angka di snapshot dengan implementasi DS terpisah.

Kode ini sengaja TIDAK mengimpor waskita.engine. Yang diambil dari waskita hanya
aturannya (ambang, tabel massa, waktu paruh, bobot), karena aturan itulah yang diuji.
Himpunan disimpan sebagai frozenset huruf, bukan bitmask seperti di engine.

    python tests/e2e/verify.py snapshot.json --out report.json
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from waskita import config as cfg  # noqa: E402  (hanya aturan, bukan engine)

THETA = frozenset("NRBCWD")
ATTACK = frozenset("RBCWD")
CLASSES = "NRBCWD"
TOL = 1e-9


def fs(focal: str) -> frozenset:
    return THETA if focal == "Θ" else frozenset(c for c in focal if c in CLASSES)


def show(A: frozenset) -> str:
    if A == THETA:
        return "Θ"
    return "{" + ",".join(c for c in CLASSES if c in A) + "}" if A else "∅"


# ---------------------------------------------------------------- aturan DS
def level_of(etype: str, value: float) -> int:
    return sum(1 for t in cfg.THRESHOLDS[etype] if value >= t)


def simple(A, s):
    s = min(max(s, 0.0), 0.95)
    return {A: s, THETA: 1 - s} if A != THETA and s > 0 else {THETA: 1.0}


def discount(m, a):
    out = {A: a * v for A, v in m.items() if A != THETA}
    out[THETA] = 1 - a + a * m.get(THETA, 0.0)
    return out


def conj(m1, m2):
    out = {}
    for A, x in m1.items():
        for Bs, y in m2.items():
            out[A & Bs] = out.get(A & Bs, 0.0) + x * y
    return out


def combine(ms, variant):
    """Mengembalikan (massa, K_total, langkah)."""
    steps = []
    if not ms:
        return {THETA: 1.0}, 0.0, steps
    if len(ms) == 1:
        return dict(ms[0]), 0.0, steps
    keep = 1.0
    if variant == "murphy":
        keys = set().union(*ms)
        avg = {A: sum(m.get(A, 0.0) for m in ms) / len(ms) for A in keys}
        steps.append(("rata-rata", dict(avg), 0.0))
        acc = avg
        for i in range(len(ms) - 1):
            c = conj(acc, avg)
            k = c.pop(frozenset(), 0.0)
            acc = {A: v / (1 - k) for A, v in c.items()}
            keep *= 1 - k
            steps.append((f"⊕ rata-rata (ke-{i + 2})", dict(acc), k))
    else:
        acc = ms[0]
        for i, m in enumerate(ms[1:], 2):
            c = conj(acc, m)
            k = c.pop(frozenset(), 0.0)
            if variant == "yager":
                c[THETA] = c.get(THETA, 0.0) + k
                acc = c
            else:
                acc = {A: v / (1 - k) for A, v in c.items()}
            keep *= 1 - k
            steps.append((f"⊕ bukti ke-{i}", dict(acc), k))
    return {A: v for A, v in acc.items() if v > 1e-12}, 1 - keep, steps


def bel(m, A):
    return sum(v for X, v in m.items() if X and X <= A)


def pl(m, A):
    return sum(v for X, v in m.items() if X & A)


def betp(m, c):
    tot = sum(v for X, v in m.items() if X)
    return sum(v / len(X) for X, v in m.items() if c in X) / tot if tot > 0 else 0.0


def shapley(ms, variant, target):
    n = len(ms)
    memo = {}

    def val(S):
        if S not in memo:
            memo[S] = bel(combine([ms[i] for i in sorted(S)], variant)[0], target) if S else 0.0
        return memo[S]

    phi = []
    for k in range(n):
        others = [i for i in range(n) if i != k]
        tot = 0.0
        for r in range(n):
            w = math.factorial(r) * math.factorial(n - r - 1) / math.factorial(n)
            for S in itertools.combinations(others, r):
                S = frozenset(S)
                tot += w * (val(S | {k}) - val(S))
        phi.append(tot)
    return phi


def priority(stage, score):
    if stage == "C" or score >= cfg.PRIORITY_CUT["P1"]:
        return "P1"
    if score >= cfg.PRIORITY_CUT["P2"]:
        return "P2"
    if score >= cfg.PRIORITY_CUT["P3"]:
        return "P3"
    return "-"


# ---------------------------------------------------------------- verifikasi
def verify(inc: dict, variant: str, table: dict) -> dict:
    now = inc["computed_at"]
    checks = []

    def check(name, mine, theirs):
        if isinstance(mine, float) or isinstance(theirs, float):
            ok = abs(mine - theirs) <= TOL
            diff = abs(mine - theirs)
        else:
            ok, diff = mine == theirs, 0.0
        checks.append({"name": name, "mine": mine, "waskita": theirs, "ok": ok, "diff": diff})

    slots = sorted(inc["slots"], key=lambda s: (s["t_obs"], s["etype"]))
    rows, ms = [], []
    for s in slots:
        e = s["etype"]
        entry = table["evidence"][e]
        lv = level_of(e, s["value"])
        s_rule = entry["s"][min(lv, len(entry["s"])) - 1]
        hl = cfg.HALF_LIFE_MIN[cfg.CATALOG[e]["group"]]
        a = 2 ** (-max(0.0, now - s["t_obs"]) / (hl * 60))
        A = fs(entry["focal"])
        m = discount(simple(A, s_rule), a)
        check(f"{e} level dari nilai {s['value']}", lv, s["level"])
        check(f"{e} massa s (tabel)", float(s_rule), float(s["s"]))
        check(f"{e} fokus", show(A), show(fs(s["focal"])))
        check(f"{e} α", a, s["alpha"])
        rows.append({"etype": e, "name": s["name"], "value": s["value"], "level": lv, "thresholds": cfg.THRESHOLDS[e],
                     "s": s_rule, "focal": show(A), "half_life": hl, "age": now - s["t_obs"], "alpha": a,
                     "m_focal": m.get(A, 0.0) if A != THETA else 0.0, "m_theta": m[THETA],
                     "detail": s["detail"], "shapley_waskita": s["contrib"]})
        ms.append(m)

    m, K, steps = combine(ms, variant)
    meas = {c: {"bel": bel(m, frozenset(c)), "pl": pl(m, frozenset(c)), "betp": betp(m, c)} for c in CLASSES}
    for c in inc["classes"]:
        for q in ("bel", "pl", "betp"):
            check(f"{q}({c['k']})", meas[c["k"]][q], c[q])
    att_bel, att_pl = bel(m, ATTACK), pl(m, ATTACK)
    top = max(CLASSES, key=lambda c: meas[c]["betp"])
    check("K total", K, inc["conflict"])
    check("m(Θ)", m.get(THETA, 0.0), inc["uncertainty"])
    check("Bel(serangan)", att_bel, inc["att_bel"])
    check("Pl(serangan)", att_pl, inc["att_pl"])
    check("kelas teratas (BetP maks)", top, inc["top"])

    score = max(meas[c]["bel"] * cfg.PRIORITY_WEIGHT[c] for c in "RBCWD")
    check("skor prioritas", score, inc["score"])
    check("prioritas", priority(inc["stage"], score), inc["priority"])

    # Tahap hanya naik: tahap tercatat minimal setinggi kelas yang sekarang lolos ambang.
    reach = [c for c in "RBCWD" if meas[c]["bel"] >= cfg.STAGE_THRESHOLD[c]]
    need = max((cfg.STAGE_RANK[c] for c in reach), default=0)
    check("tahap ≥ kelas yang lolos ambang sekarang", inc["stage_rank"] >= need, True)

    # Status: Terbuka kalau Bel ≥ 0,3; Pantau kalau ada slot serangan dan Pl ≥ 0,5.
    if att_bel >= cfg.OPEN_BEL:
        exp_status = "open"
    elif inc["status"] in ("open", "watch") and att_bel >= cfg.CLOSE_BEL:
        exp_status = inc["status"]
    elif inc["status"] == "open":
        exp_status = "open"  # di bawah 0,2 tapi belum 30 menit
    elif any(r["focal"] != "{N}" for r in rows) and att_pl >= cfg.WATCH_PL:
        exp_status = "watch"
    else:
        exp_status = inc["status"]
    check("status", exp_status, inc["status"])

    if 0 < len(ms) <= 10:
        phi = shapley(ms, variant, frozenset(top))
        for r, p in zip(rows, phi):
            r["shapley"] = p
            check(f"{r['etype']} Shapley", p, r["shapley_waskita"])
        check("Σ Shapley = Bel(kelas teratas)", sum(phi), meas[top]["bel"])

    return {
        "id": inc["id"], "ip": inc["ip"], "variant": variant, "computed_at": now,
        "slots": rows, "steps": [(t, {show(A): v for A, v in st.items()}, k) for t, st, k in steps],
        "mass": {show(A): v for A, v in sorted(m.items(), key=lambda kv: -kv[1])},
        "K": K, "measures": meas, "att_bel": att_bel, "att_pl": att_pl, "top": top, "score": score,
        "priority": inc["priority"], "stage": inc["stage"], "status": inc["status"],
        "history": [h.get("stage") or h.get("event") for h in inc["history"]],
        "narrative": inc["narrative"],
        "checks": checks, "ok": all(c["ok"] for c in checks),
        "max_diff": max((c["diff"] for c in checks), default=0.0),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    snap = json.loads(Path(a.snapshot).read_text(encoding="utf-8"))
    table = cfg.load_mass_table()
    plan = {ip: (key, exp) for key, ip, exp in snap["plan"]}
    report = {"plan": snap["plan"], "variants": {}, "stats": snap.get("stats"), "table_version": table["version"]}
    total = bad = 0
    worst = 0.0
    for v, incs in snap["variants"].items():
        out = []
        for inc in incs:
            r = verify(inc, v, table)
            r["scenario"], r["expect"] = plan.get(inc["ip"], (None, None))
            out.append(r)
            total += len(r["checks"])
            bad += sum(not c["ok"] for c in r["checks"])
            worst = max(worst, r["max_diff"])
            for c in r["checks"]:
                if not c["ok"]:
                    print(f"  BEDA [{v}] {inc['ip']} {c['name']}: hitung={c['mine']} waskita={c['waskita']}")
        report["variants"][v] = out
    report["summary"] = {"checks": total, "failed": bad, "max_diff": worst}
    Path(a.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{total} pemeriksaan, {bad} beda, selisih terbesar {worst:.2e}")


if __name__ == "__main__":
    main()
