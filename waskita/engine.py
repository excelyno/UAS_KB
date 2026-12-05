"""Correlator + prioritizer: bukti → insiden (per IP sumber dan per target)."""
import json
import sqlite3

from . import ds
from .evidence import Extractor
from .masses import TABLE

THETA_TGT = frozenset({"N", "D"})
CHAIN = ["R", "BF", "C"]                       # tahap hanya naik
SEVERITY = {"R": 1, "BF": 2, "W": 3, "D": 3, "C": 4}
THRESHOLD = 0.3                                # Bel(serangan) ≥ 0,3 → insiden
IDLE_RESET = 3600                              # 1 jam sepi → insiden berikutnya baru
MAX_ACTIVE = 40                                # batas bukti aktif per insiden
MIN_ALPHA = 0.05                               # bukti dengan α < ini dibuang
HIST_BUCKET = 300                              # histogram event per 5 menit


def priority(score):
    # shortcut: batas P1-P4 manual; dikalibrasi dengan data validasi di fase 3
    return "P1" if score >= 2.5 else "P2" if score >= 1.5 else "P3" if score >= 0.75 else "P4"


SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, ts REAL, key TEXT, level TEXT,
  ind TEXT, focal TEXT, m REAL, detail TEXT, incident INTEGER);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, key TEXT, level TEXT, opened REAL,
  updated REAL, cls TEXT, stage TEXT, bel REAL, score REAL, priority TEXT, n_ev INTEGER,
  rule TEXT, results TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS hist(bucket INTEGER, source TEXT, n INTEGER, PRIMARY KEY(bucket, source));
"""


def connect(path):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


class Engine:
    def __init__(self, db, rule="murphy", table=TABLE, threshold=THRESHOLD, extractor=None):
        self.db, self.rule, self.table, self.threshold = db, rule, table, threshold
        self.ex = extractor or Extractor()
        self.state = {}       # key -> {"evs": [...], "last": ts, "incident": id|None, "stage": i}
        self.n_events, self.hist = 0, {}

    def _masses(self, evs, now, theta):
        ms = []
        for ev in evs:
            focal, m, half = self.table[ev["ind"]]
            alpha = 2 ** (-(now - ev["ts"]) / half)
            ms.append(ds.discount(ds.mass(focal, m, theta), alpha, theta))
        return ms

    def evaluate(self, evs, now, theta=ds.THETA):
        """Hitung ketiga aturan + kontribusi tiap bukti (leave-one-out pada aturan aktif)."""
        ms = self._masses(evs, now, theta)
        res = {r: ds.summary(*ds.combine(ms, r)) for r in ds.RULES}
        base = res[self.rule]["bel_attack"]
        for i, ev in enumerate(evs):
            rest = ms[:i] + ms[i + 1:]
            ev["contrib"] = base - ds.summary(*ds.combine(rest, self.rule))["bel_attack"] if rest else base
        return res

    def feed(self, event):
        self.n_events += 1
        b = (int(event["ts"] // HIST_BUCKET), event["source"])
        self.hist[b] = self.hist.get(b, 0) + 1
        for ev in self.ex.feed(event):
            self._on_evidence(ev)

    def _view(self, st, r, rule, level):
        """Keputusan satu aturan: kelas, tahap (tidak turun), skor, prioritas, pernah ≥ ambang."""
        cls = r["top"] if level == "ip" else "D"
        if cls in CHAIN and r["betp"][cls] >= self.threshold:
            st["stage"][rule] = max(st["stage"][rule], CHAIN.index(cls))
        stage = CHAIN[st["stage"][rule]] if st["stage"][rule] >= 0 else None
        if level == "ip":
            # Compromise yang sudah tercapai tetap dihitung keparahannya walau bukti meluruh
            score = max(r["betp"][cls] * SEVERITY[cls], r["bel_attack"] * SEVERITY.get(stage, 0))
        else:
            score = r["bel_attack"] * SEVERITY["D"]
        st["peak"][rule] = max(st["peak"][rule], r["bel_attack"])
        if st["peak"][rule] >= self.threshold and rule not in st["first"]:
            st["first"][rule] = st["last"]  # waktu pertama aturan ini menandai insiden (time-to-detect)
        return {"bel": r["bel_attack"], "cls": cls, "stage": stage, "score": score,
                "priority": priority(score), "flagged": rule in st["first"], "first": st["first"].get(rule)}

    def _on_evidence(self, ev):
        key, now = ev["key"], ev["ts"]
        st = self.state.get(key)
        if st is None or now - st["last"] > IDLE_RESET:
            st = self.state[key] = {"evs": [], "last": now, "incident": None,
                                    "stage": dict.fromkeys(ds.RULES, -1), "peak": dict.fromkeys(ds.RULES, 0.0), "first": {}}
        focal, m, half = self.table[ev["ind"]]
        st["evs"] = [e for e in st["evs"] if 2 ** (-(now - e["ts"]) / self.table[e["ind"]][2]) >= MIN_ALPHA]
        st["evs"] = (st["evs"] + [ev])[-MAX_ACTIVE:]
        st["last"] = now
        theta = THETA_TGT if ev["level"] == "target" else ds.THETA
        res = self.evaluate(st["evs"], now, theta)
        view = {r: self._view(st, res[r], r, ev["level"]) for r in ds.RULES}

        cur = self.db.execute(
            "INSERT INTO evidence(ts,key,level,ind,focal,m,detail,incident) VALUES(?,?,?,?,?,?,?,?)",
            (now, key, ev["level"], ev["ind"], ",".join(sorted(focal)), m, ev["detail"], st["incident"]))
        ev["id"] = cur.lastrowid
        # insiden disimpan bila SALAH SATU aturan ≥ ambang; web menyaring per aturan pilihan
        if any(v["flagged"] for v in view.values()):
            v = view[self.rule]
            payload = json.dumps({"results": res, "view": view, "evidence": [
                {k: e.get(k) for k in ("id", "ts", "ind", "detail", "contrib")} for e in st["evs"]]})
            row = (now, v["cls"], v["stage"], v["bel"], v["score"], v["priority"], len(st["evs"]), self.rule, payload)
            if st["incident"] is None:
                cur = self.db.execute(
                    "INSERT INTO incidents(key,level,opened,updated,cls,stage,bel,score,priority,n_ev,rule,results)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (key, ev["level"], now) + row)
                st["incident"] = cur.lastrowid
                ids = [e["id"] for e in st["evs"]]
                self.db.execute(f"UPDATE evidence SET incident=? WHERE id IN ({','.join('?' * len(ids))})",
                                [st["incident"], *ids])
            else:
                self.db.execute("UPDATE incidents SET updated=?,cls=?,stage=?,bel=?,score=?,priority=?,"
                                "n_ev=?,rule=?,results=? WHERE id=?", row + (st["incident"],))

    def flush(self):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('events', ?)",
                        (str(int(self._meta("events")) + self.n_events),))
        self.db.executemany("INSERT INTO hist VALUES(?,?,?) ON CONFLICT(bucket,source) DO UPDATE SET n=n+excluded.n",
                            [(b, s, n) for (b, s), n in self.hist.items()])
        self.n_events, self.hist = 0, {}
        self.db.commit()

    def _meta(self, k, default="0"):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else default
