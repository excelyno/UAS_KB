"""Evaluasi Waskita pada data lab berlabel.

  python -m waskita.evaluate            → data/results.md + data/results.json

Label per IP: setiap skenario lab punya IP sendiri (172.30.<sesi>.x), jadi kelas bukti = kelas
skenario pemilik IP-nya. IP di luar lab (bot internet) diabaikan. Bukti level server diberi
label D bila jatuh di jendela skenario DoS, selain itu N.
"""
import csv
import json
import os
import random
import statistics
import time
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

from . import ds
from .engine import CHAIN, Engine, connect
from .evidence import Extractor
from .masses import TABLE, estimate
from .parse import parse

ROOT = Path(__file__).resolve().parent.parent
SESS = Path(os.environ.get("WASKITA_SESSIONS", ROOT / "data" / "sessions"))
ATTACK = ["R", "BF", "C", "W", "D"]
RULES = list(ds.RULES)
GRACE = 120  # detik setelah skenario selesai yang masih dihitung milik skenario itu (level server)


# ---------- data ----------
def load_labels():
    by = defaultdict(list)
    with open(SESS / "labels.csv") as f:
        for r in csv.DictReader(f):
            r["ips"] = r["ips"].split(";")
            r["start"], r["end"] = float(r["start"]), float(r["end"])
            by[int(r["session"])].append(r)
    return dict(by)


def events(sess):
    out = []
    for name in ("auth.log", "access.log"):
        p = SESS / f"s{sess:02d}" / name
        if p.exists():
            out += [e for ln in p.read_text(errors="replace").splitlines() if (e := parse(ln))]
    return sorted(out, key=lambda e: e["ts"])


class Labeler:
    def __init__(self, scen):
        self.scen = scen
        self.ip = {ip: s["cls"] for s in scen for ip in s["ips"]}
        self.dos = [(s["start"], s["end"] + GRACE) for s in scen if s["cls"] == "D"]

    def __call__(self, key, ts):
        if key == "target":
            return "D" if any(a <= ts <= b for a, b in self.dos) else "N"
        return self.ip.get(key)  # None = bukan IP lab


class Only(Extractor):
    """Ablasi: buang indikator tertentu (mis. level target atau bukti Normal)."""
    def __init__(self, drop, **kw):
        super().__init__(**kw)
        self.drop = drop

    def feed(self, e):
        return [x for x in super().feed(e) if x["ind"] not in self.drop]


# ---------- estimasi massa dari data latih ----------
def estimate_table(train, labels, evcache, lam=10):
    counts = defaultdict(Counter)
    for s in train:
        lab, ex = Labeler(labels[s]), Extractor()
        for e in evcache[s]:
            for ev in ex.feed(e):
                if (y := lab(ev["key"], ev["ts"])) is not None:
                    counts[ev["ind"]][y] += 1
    table, info = dict(TABLE), {}
    for ind, c in counts.items():
        n = sum(c.values())
        (top, kt), *rest = c.most_common()
        A = {top}
        # himpunan fokus dari pola data: 2 kelas serangan yang sama-sama sering → {A, B}
        if rest and top != "N" and rest[0][0] != "N" and rest[0][1] >= 0.3 * n:
            A.add(rest[0][0])
        k = sum(c[x] for x in A)
        table[ind] = (A, estimate(k, n, lam), TABLE[ind][2])
        info[ind] = {"n": n, "labels": dict(c), "focal": sorted(A), "m": round(table[ind][1], 3),
                     "manual": [sorted(TABLE[ind][0]), TABLE[ind][1]]}
    return table, info


# ---------- jalankan engine ----------
def run(sessions, evcache, table=TABLE, threshold=0.3, extractor=lambda: Extractor()):
    out = {}
    for s in sessions:
        db = connect(":memory:")
        eng = Engine(db, "murphy", table, threshold, extractor())
        for e in evcache[s]:
            eng.feed(e)
        eng.flush()
        inc = [{"id": r["id"], "key": r["key"], "level": r["level"], "updated": r["updated"], **json.loads(r["results"])}
               for r in db.execute("SELECT * FROM incidents")]
        ev = [dict(r) for r in db.execute("SELECT * FROM evidence")]
        out[s] = {"inc": inc, "ev": ev}
    return out


def match(cls, v):
    pred = v["cls"]
    if cls in CHAIN and v["stage"] and CHAIN.index(v["stage"]) >= CHAIN.index(cls):
        return True
    return pred == cls


def predicted(v):
    return "C" if v["stage"] == "C" else v["cls"]


def score(res, labels, sessions, rule):
    """Waskita dengan satu aturan → metrik + vektor deteksi per instans (untuk McNemar)."""
    det, ttd, inst_cls, tp_cls, pred_cls, fp_norm, n_inc, n_alert, hours = [], [], [], Counter(), Counter(), 0, 0, 0, 0
    for s in sessions:
        lab, R = Labeler(labels[s]), res[s]
        flagged = {i["id"]: i for i in R["inc"] if i["view"][rule]["flagged"]}
        lab_inc = [i for i in flagged.values() if i["key"] == "target" or lab(i["key"], 0) is not None]
        n_inc += len(lab_inc)
        n_alert += sum(1 for e in R["ev"] if "N" not in e["focal"] and (e["key"] == "target" or lab(e["key"], 0)))
        bg = next(x for x in labels[s] if x["scenario"] == "normal_bg")
        hours += (bg["end"] - bg["start"]) / 3600
        for i in lab_inc:
            v = i["view"][rule]
            pred_cls[predicted(v)] += 1
            if i["key"] == "target":
                ok = any(lab("target", e["ts"]) == "D" for e in R["ev"] if e["incident"] == i["id"])
            else:
                y = lab(i["key"], 0)
                ok = y != "N" and match(y, v)
                fp_norm += y == "N"
            if ok:
                tp_cls[predicted(v)] += 1
        for sc in labels[s]:
            if sc["cls"] == "N":
                continue
            hit = [i["view"][rule]["first"] for i in flagged.values()
                   if i["key"] in sc["ips"] and match(sc["cls"], i["view"][rule])]
            if sc["cls"] == "D":
                hit += [e["ts"] for e in R["ev"] if e["key"] == "target" and e["incident"] in flagged
                        and sc["start"] - 30 <= e["ts"] <= sc["end"] + GRACE]
            det.append(bool(hit))
            inst_cls.append(sc["cls"])
            if hit:
                ttd.append(max(0.0, min(hit) - sc["start"]))
    return summarize(det, inst_cls, tp_cls, pred_cls, n_inc, n_alert, fp_norm, hours, ttd)


def score_rules_baseline(res, labels, sessions, grouped):
    """B0: tiap alert rule (bukti tanpa kelas N) = 1 alert. B1: dikelompokkan per IP per 30 menit."""
    det, ttd, inst_cls, tp_cls, pred_cls, fp_norm, n_alert, hours = [], [], [], Counter(), Counter(), 0, 0, 0
    for s in sessions:
        lab = Labeler(labels[s])
        al = [e for e in res[s]["ev"] if "N" not in e["focal"] and (e["key"] == "target" or lab(e["key"], 0))]
        n_alert += len(al)
        bg = next(x for x in labels[s] if x["scenario"] == "normal_bg")
        hours += (bg["end"] - bg["start"]) / 3600
        units = defaultdict(list)
        for e in al:
            units[(e["key"], int(e["ts"] // 1800)) if grouped else e["id"]].append(e)
        for es in units.values():
            classes = set(",".join(e["focal"] for e in es).split(","))
            y = lab(es[0]["key"], es[0]["ts"])
            pred = Counter(c for e in es for c in e["focal"].split(",")).most_common(1)[0][0]
            pred_cls[pred] += 1
            if y != "N" and (y in classes or (y == "C" and "BF" in classes and "C" in classes)):
                tp_cls[pred] += 1
            fp_norm += y == "N"
        for sc in labels[s]:
            if sc["cls"] == "N":
                continue
            hit = [e["ts"] for e in al if (e["key"] in sc["ips"] or (e["key"] == "target" and sc["cls"] == "D"
                   and sc["start"] - 30 <= e["ts"] <= sc["end"] + GRACE)) and sc["cls"] in e["focal"].split(",")]
            det.append(bool(hit))
            inst_cls.append(sc["cls"])
            if hit:
                ttd.append(max(0.0, min(hit) - sc["start"]))
    return summarize(det, inst_cls, tp_cls, pred_cls, sum(pred_cls.values()), n_alert, fp_norm, hours, ttd)


def summarize(det, inst_cls, tp_cls, pred_cls, n_out, n_alert, fp_norm, hours, ttd):
    recall = sum(det) / len(det) if det else 0
    tp = sum(tp_cls.values())
    precision = tp / n_out if n_out else 0
    f1s = []
    for c in ATTACK:
        rc = [d for d, k in zip(det, inst_cls) if k == c]
        r = sum(rc) / len(rc) if rc else 0
        p = tp_cls[c] / pred_cls[c] if pred_cls[c] else 0
        f1s.append(2 * p * r / (p + r) if p + r else 0)
    return {"recall": recall, "precision": precision, "macro_f1": sum(f1s) / len(f1s),
            "f1_per_class": dict(zip(ATTACK, f1s)), "fp_per_hour": fp_norm / hours if hours else 0,
            "alerts_out": n_out, "alerts_b0": n_alert, "reduction": 1 - n_out / n_alert if n_alert else 0,
            "ttd_median_s": statistics.median(ttd) if ttd else None, "det": det, "n_instances": len(det)}


# ---------- statistik ----------
def mcnemar(a, b):
    """Uji McNemar eksak (binomial) atas instans yang terdeteksi salah satu saja."""
    b10 = sum(x and not y for x, y in zip(a, b))
    b01 = sum(y and not x for x, y in zip(a, b))
    n = b10 + b01
    p = min(1.0, 2 * sum(comb(n, i) for i in range(min(b10, b01) + 1)) / 2 ** n) if n else 1.0
    return {"only_a": b10, "only_b": b01, "p": p}


def boot_ci(det, iters=2000, seed=0):
    rnd = random.Random(seed)
    vals = sorted(sum(rnd.choices(det, k=len(det))) / len(det) for _ in range(iters)) if det else [0]
    return vals[int(0.025 * len(vals))], vals[int(0.975 * len(vals)) - 1]


# ---------- laporan ----------
def pct(x):
    return f"{100 * x:.1f}%"


def row(name, m):
    t = f"{m['ttd_median_s']:.0f} dtk" if m["ttd_median_s"] is not None else "—"
    return (f"| {name} | {pct(m['recall'])} | {pct(m['precision'])} | {m['macro_f1']:.3f} | "
            f"{m['fp_per_hour']:.2f} | {m['alerts_out']} | {pct(m['reduction'])} | {t} |")


HEAD = ("| Metode | Recall | Precision | Macro-F1 | FP/jam | Keluaran | Alert berkurang | TTD median |\n"
        "|---|---|---|---|---|---|---|---|")


def main():
    labels = load_labels()
    split = defaultdict(list)
    for s, rows in labels.items():
        split[rows[0]["split"]].append(s)
    train, val, test = split["train"], split["val"], split["test"]
    evcache = {s: events(s) for s in labels}
    print(f"sesi latih {train}, validasi {val}, uji {test}; event: {sum(len(v) for v in evcache.values())}")

    # kalibrasi λ (penyusut massa bukti jarang) dan ambang Bel di validasi (Murphy), lalu dibekukan
    tables = {lam: estimate_table(train, labels, evcache, lam) for lam in (0, 2, 5, 10)}
    cal = {(lam, th): score(run(val, evcache, tables[lam][0], th), labels, val, "murphy")["macro_f1"]
           for lam in tables for th in (0.2, 0.3, 0.4, 0.5)}
    lam, th = max(cal, key=lambda k: (cal[k], k[0] == 10, -abs(k[1] - 0.3)))
    table, info = tables[lam]

    t0 = time.perf_counter()
    res = run(test, evcache, table, th)
    elapsed = time.perf_counter() - t0
    n_ev = sum(len(evcache[s]) for s in test)
    res_manual = run(test, evcache, TABLE, th)

    main_tab = {r: score(res, labels, test, r) for r in RULES}
    res10 = run(test, evcache, tables[10][0], th) if lam != 10 else res
    lam10_tab = {r: score(res10, labels, test, r) for r in RULES}
    manual_tab = {r: score(res_manual, labels, test, r) for r in RULES}
    b0 = score_rules_baseline(res, labels, test, grouped=False)
    b1 = score_rules_baseline(res, labels, test, grouped=True)

    stats = {f"{a} vs {b}": mcnemar(main_tab[a]["det"], main_tab[b]["det"]) for a, b in
             (("dempster", "yager"), ("dempster", "murphy"), ("yager", "murphy"))}
    stats.update({f"{r} vs B0": mcnemar(main_tab[r]["det"], b0["det"]) for r in RULES})

    # subset konflik tinggi: insiden lab yang konflik K (Dempster) ≥ 0,5
    hc = {r: [0, 0] for r in RULES}
    for s in test:
        lab = Labeler(labels[s])
        for i in res[s]["inc"]:
            y = lab(i["key"], 0) if i["key"] != "target" else None
            if y and i["results"]["dempster"]["K"] >= 0.5:
                for r in RULES:
                    v = i["view"][r]
                    hc[r][0] += 1
                    hc[r][1] += (y == "N" and not v["flagged"]) or (y != "N" and v["flagged"] and match(y, v))

    N_INDS = {k for k, v in TABLE.items() if "N" in v[0]}
    T_INDS = {k for k in TABLE if k.startswith("tgt_")}
    abl = {
        "Lengkap (massa data)": res,
        "Massa manual": res_manual,
        "Tanpa peluruhan waktu": run(test, evcache, {k: (a, m, 1e12) for k, (a, m, h) in table.items()}, th),
        "Satu bukti per baris log": run(test, evcache, table, th, lambda: Extractor(cooldown=False)),
        "Tanpa korelasi level server": run(test, evcache, table, th, lambda: Only(T_INDS)),
        "Tanpa bukti Normal": run(test, evcache, table, th, lambda: Only(N_INDS)),
    }
    abl_tab = {k: score(v, labels, test, "murphy") for k, v in abl.items()}

    sens_th = {t: score(run(test, evcache, table, t), labels, test, "murphy") for t in (0.2, 0.3, 0.4, 0.5)}
    sens_hl = {f: score(run(test, evcache, {k: (a, m, h * f) for k, (a, m, h) in table.items()}, th), labels, test, "murphy")
               for f in (0.25, 0.5, 1, 2, 4)}

    lat = []
    eng = Engine(connect(":memory:"), "murphy", table, th)
    for s in test:
        for e in evcache[s]:
            a = time.perf_counter()
            eng.feed(e)
            lat.append(time.perf_counter() - a)
    lat.sort()

    n_inst = main_tab["murphy"]["n_instances"]
    L = [f"# Hasil evaluasi Waskita\n",
         f"Sesi latih {train}, validasi {val}, uji {test}. Instans serangan di uji: **{n_inst}**. "
         f"Hasil kalibrasi di validasi: **λ = {lam}**, **ambang Bel = {th}** (macro-F1 validasi {cal[(lam, th)]:.3f}; "
         f"terbaik dengan λ = 10 usulan proposal: {max(v for k, v in cal.items() if k[0] == 10):.3f}).\n",
         "## X2 · Waskita vs baseline (sesi uji, massa dari data latih)\n", HEAD,
         row("B0 rule threshold", b0), row("B1 rule + kelompok per IP 30 mnt", b1),
         *[row(f"Waskita · {r.capitalize()}", main_tab[r]) for r in RULES],
         "\nInterval kepercayaan 95% recall (bootstrap): "
         + ", ".join(f"{r.capitalize()} {pct(a)}–{pct(b)}" for r in RULES for a, b in [boot_ci(main_tab[r]['det'])]) + "\n",
         "F1 per kelas (Murphy): " + ", ".join(f"{ds.NAMES[c]} {v:.2f}" for c, v in main_tab["murphy"]["f1_per_class"].items()) + "\n",
         "## X3 · Dempster vs Yager vs Murphy\n", "Massa data dengan λ = 10 (nilai proposal):\n", HEAD,
         *[row(f"{r.capitalize()} · λ=10", lam10_tab[r]) for r in RULES],
         "\nMassa manual (pembanding):\n", HEAD,
         *[row(f"{r.capitalize()} · massa manual", manual_tab[r]) for r in RULES],
         f"\nSubset konflik tinggi (insiden lab dengan K Dempster ≥ 0,5; n = {hc['dempster'][0]}): "
         + ", ".join(f"{r.capitalize()} benar {b}/{a}" for r, (a, b) in hc.items()) + "\n",
         "Uji McNemar (deteksi per instans):\n", "| Pasangan | Hanya A | Hanya B | p |\n|---|---|---|---|",
         *[f"| {k} | {v['only_a']} | {v['only_b']} | {v['p']:.3f} |" for k, v in stats.items()],
         "\n## X4 · Ablasi (Murphy)\n", HEAD, *[row(k, v) for k, v in abl_tab.items()],
         "\n## X5 · Sensitivitas (Murphy)\n", "Ambang Bel:\n", HEAD, *[row(f"ambang {k}", v) for k, v in sens_th.items()],
         "\nWaktu paruh (× nilai tabel):\n", HEAD, *[row(f"waktu paruh ×{k}", v) for k, v in sens_hl.items()],
         "\n## X6 · Kinerja (replay sesi uji, laptop WSL)\n",
         f"- {n_ev} event dalam {elapsed:.2f} dtk → **{n_ev / elapsed:,.0f} event/dtk**",
         f"- latensi proses per event: median {1e3 * lat[len(lat) // 2]:.3f} ms, p95 {1e3 * lat[int(.95 * len(lat))]:.3f} ms, "
         f"maks {1e3 * lat[-1]:.1f} ms (tanpa waktu kirim SSH)\n",
         "## Massa hasil estimasi dari data latih\n", "| Indikator | n | label di data latih | fokus (data) | m (data) | manual |\n|---|---|---|---|---|---|",
         *[f"| `{k}` | {v['n']} | {v['labels']} | {{{','.join(v['focal'])}}} | {v['m']} | {{{','.join(v['manual'][0])}}} {v['manual'][1]} |"
           for k, v in sorted(info.items())],
         "\nIndikator tanpa kemunculan di data latih memakai massa manual: "
         + (", ".join(f"`{k}`" for k in TABLE if k not in info) or "—") + "\n"]
    (SESS.parent / "results.md").write_text("\n".join(L), encoding="utf-8")
    strip = lambda m: {k: v for k, v in m.items() if k != "det"}
    (SESS.parent / "results.json").write_text(json.dumps({
        "threshold": th, "lambda": lam, "calibration": {f"lam={k[0]} th={k[1]}": v for k, v in cal.items()}, "main": {r: strip(m) for r, m in main_tab.items()},
        "manual": {r: strip(m) for r, m in manual_tab.items()}, "b0": strip(b0), "b1": strip(b1),
        "mcnemar": stats, "high_conflict": hc, "ablation": {k: strip(v) for k, v in abl_tab.items()},
        "masses": info}, indent=1), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
