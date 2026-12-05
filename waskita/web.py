"""Dashboard FastAPI. Membaca SQLite yang ditulis `replay`/`live`."""
import json
import os
from collections import Counter
from datetime import datetime
from functools import reduce
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from . import ds
from .engine import CHAIN, HIST_BUCKET, THETA_TGT, connect
from .masses import TABLE

HERE = Path(__file__).parent
app = FastAPI(title="Waskita")
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
tpl = Jinja2Templates(directory=HERE / "templates")
tpl.env.filters["t"] = lambda ts: datetime.fromtimestamp(ts).strftime("%d %b %H:%M:%S")
tpl.env.filters["names"] = lambda s: " / ".join(ds.NAMES[c] for c in ds.CLASSES if c in s)
RULE_NAMES = {"dempster": "Dempster", "yager": "Yager", "murphy": "Murphy"}
tpl.env.globals.update(NAMES=ds.NAMES, TABLE=TABLE, RULE_NAMES=RULE_NAMES, CHAIN=CHAIN)


def db():
    return connect(os.environ.get("WASKITA_DB", "waskita.db"))


def rule_of(request):
    r = request.cookies.get("rule")
    return r if r in ds.RULES else "murphy"


def page(request, name, **ctx):
    return tpl.TemplateResponse(request, name, {"rule": rule_of(request), **ctx})


def load(d, rule):
    """Insiden menurut aturan terpilih (yang pernah mencapai ambang pada aturan itu)."""
    # shortcut: parse JSON semua insiden tiap request; cukup untuk ribuan insiden, ganti kolom per aturan bila lambat
    out = []
    for row in d.execute("SELECT id,key,level,opened,updated,n_ev,results FROM incidents ORDER BY updated DESC"):
        v = json.loads(row["results"])["view"][rule]
        if v["flagged"]:
            out.append({k: row[k] for k in ("id", "key", "level", "opened", "updated", "n_ev")} | v)
    return out


def overview(d, rule):
    inc = load(d, rule)
    one = lambda q: d.execute(q).fetchone()[0] or 0
    b0 = one("SELECT count(*) FROM evidence")
    hist = d.execute("SELECT bucket, source, n FROM hist").fetchall()
    alerts_ts = [r[0] for r in d.execute("SELECT ts FROM evidence")]

    # timeline: pilih lebar bucket supaya ≤ 60 titik
    ts_all = [h[0] * HIST_BUCKET for h in hist] or [0]
    lo, hi = min(ts_all), max(ts_all) + HIST_BUCKET
    step = next((s for s in (300, 900, 1800, 3600, 10800, 21600, 86400) if (hi - lo) / s <= 60), 86400)
    n = max(1, int((hi - lo) // step) + 1)
    idx = lambda t: min(n - 1, max(0, int((t - lo) // step)))
    series = {k: [0] * n for k in ("ssh", "web", "alerts", "incidents")}
    for b, src, c in hist:
        series[src][idx(b * HIST_BUCKET)] += c
    for t in alerts_ts:
        series["alerts"][idx(t)] += 1
    for i in inc:
        series["incidents"][idx(i["opened"])] += 1

    top = d.execute("SELECT key, count(*) c FROM evidence WHERE level='ip' GROUP BY key ORDER BY c DESC LIMIT 7").fetchall()
    cls_of = {}
    for i in reversed(inc):
        cls_of[i["key"]] = i["cls"]
    stage = Counter(i["stage"] for i in inc if i["stage"])
    return {
        "rule": rule,
        "kpi": {"events": int(one("SELECT v FROM meta WHERE k='events'")), "alerts": b0,
                "grouped": one("SELECT count(DISTINCT key || '-' || CAST(ts / 1800 AS INT)) FROM evidence"),
                "incidents": len(inc), "reduction": (1 - len(inc) / b0) * 100 if b0 else 0,
                "critical": sum(i["priority"] in ("P1", "P2") for i in inc),
                "sources": len({i["key"] for i in inc if i["level"] == "ip"})},
        "timeline": {"start": lo, "step": step, **series},
        "classes": Counter(i["cls"] for i in inc),
        "priority": Counter(i["priority"] for i in inc),
        # tahap yang pernah dicapai: insiden di C juga pernah lewat BF dan R
        "chain": {c: sum(v for s, v in stage.items() if CHAIN.index(s) >= k) for k, c in enumerate(CHAIN)},
        "top": [{"key": k, "alerts": c, "cls": cls_of.get(k)} for k, c in top],
        "indicators": dict(d.execute("SELECT ind, count(*) FROM evidence GROUP BY ind ORDER BY 2 DESC").fetchall()),
        "recent": [{k: i[k] for k in ("id", "key", "cls", "priority", "bel", "stage", "updated", "level")} for i in inc[:7]],
    }


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return page(request, "overview.html", tab="overview")


@app.get("/api/overview")
def api_overview(request: Request):
    return overview(db(), rule_of(request))


@app.get("/incidents", response_class=HTMLResponse)
def incidents_page(request: Request, prio: str | None = None, cls: str | None = None):
    rows = [i for i in load(db(), rule_of(request))
            if (not prio or i["priority"] == prio) and (not cls or i["cls"] == cls)]
    return page(request, "incidents.html", tab="incidents", rows=rows[:300], prio=prio, cls=cls)


@app.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, ind: str | None = None):
    d = db()
    q, args = "SELECT * FROM evidence", ()
    if ind:
        q, args = q + " WHERE ind=?", (ind,)
    rows = d.execute(q + " ORDER BY ts DESC LIMIT 300", args).fetchall()
    inds = d.execute("SELECT ind, count(*) FROM evidence GROUP BY ind ORDER BY 2 DESC").fetchall()
    return page(request, "alerts.html", tab="alerts", rows=rows, inds=inds, ind=ind)


@app.get("/incident/{iid}", response_class=HTMLResponse)
def incident(request: Request, iid: int):
    row = db().execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
    if not row:
        raise HTTPException(404)
    data = json.loads(row["results"])
    rule = rule_of(request)
    return page(request, "incident.html", tab="incidents", i=row, v=data["view"][rule],
                r=data["results"][rule], views=data["view"], evidence=data["evidence"])


@app.get("/lab", response_class=HTMLResponse)
def lab(request: Request, incident: int | None = None):
    preset = None
    if incident:
        row = db().execute("SELECT level, results, updated FROM incidents WHERE id=?", (incident,)).fetchone()
        if row:
            evs = json.loads(row["results"])["evidence"]
            preset = {"name": f"Insiden #{incident}", "level": row["level"], "ev": [
                {"label": e["ind"], "parts": [{"focal": sorted(TABLE[e["ind"]][0]), "m": TABLE[e["ind"]][1]}],
                 "alpha": round(2 ** (-(row["updated"] - e["ts"]) / TABLE[e["ind"]][2]), 3)} for e in evs]}
    return page(request, "lab.html", tab="lab", preset=preset)


# ---------- Lab Perhitungan ----------
class Part(BaseModel):
    focal: list[str] = Field(min_length=1)
    m: float = Field(ge=0, le=1)


class Ev(BaseModel):
    label: str = ""
    parts: list[Part] = Field(min_length=1, max_length=6)
    alpha: float = Field(1.0, ge=0, le=1)


def ev_mass(e, theta):
    m = {}
    for p in e.parts:
        A = frozenset(p.focal)
        m[A] = m.get(A, 0) + p.m
    total = sum(m.values())
    if total > 1 + 1e-9:
        raise HTTPException(422, f"bukti '{e.label}': jumlah massa {total:.2f} > 1")
    m[theta] = m.get(theta, 0) + 1 - total
    return ds.discount({A: v for A, v in m.items() if v > 0}, e.alpha, theta)


class LabIn(BaseModel):
    level: str = "ip"
    ev: list[Ev] = Field(min_length=1, max_length=40)


def fmt(A, theta):
    return "Θ" if A == theta else "∅" if not A else "{" + ", ".join(c for c in ds.CLASSES if c in A) + "}"


def table(m, theta):
    order = {c: i for i, c in enumerate(ds.CLASSES)}
    return [{"set": fmt(A, theta), "v": v} for A, v in
            sorted(m.items(), key=lambda t: (t[0] == theta, len(t[0]), [order[c] for c in sorted(t[0], key=order.get)]))]


def result(m, K, theta):
    s = ds.summary(m, K)
    cls = [c for c in ds.CLASSES if c in theta]
    return {"K": K, "masses": table(m, theta), "bel": s["bel_attack"],
            "betp": {c: s["betp"][c] for c in cls}, "top": s["top"] if theta == ds.THETA else "D",
            "incident": s["bel_attack"] >= 0.3}


@app.post("/api/lab")
def api_lab(x: LabIn):
    theta = THETA_TGT if x.level == "target" else ds.THETA
    for e in x.ev:
        for p in e.parts:
            if not set(p.focal) <= theta:
                raise HTTPException(422, f"kelas {p.focal} di luar frame {sorted(theta)}")
    ms = [ev_mass(e, theta) for e in x.ev]
    out = {"inputs": [table(m, theta) for m in ms]}

    if len(ms) >= 2:  # matriks irisan dua bukti pertama, seperti tabel proposal
        out["matrix"] = {"rows": table(ms[0], theta), "cols": table(ms[1], theta), "cells": [
            [{"set": fmt(A & B, theta), "v": a * b} for B, b in ms[1].items()] for A, a in ms[0].items()]}

    # Dempster: bertahap (asosiatif)
    steps, run = [], ms[0]
    try:
        for i, m in enumerate(ms[1:], 2):
            q = ds.conjunctive(run, m)
            K = q.get(frozenset(), 0)
            raw = {A: v for A, v in q.items() if A}
            run, _ = ds._normalize(q)
            steps.append({"title": f"⊕ e{i}", "K": K, "raw": table(raw, theta), "masses": table(run, theta)})
        dem = result(*ds.dempster(ms), theta)
    except ValueError:
        dem = {"error": "K = 1 (konflik total): aturan Dempster tidak bisa dipakai."}
    dem["steps"] = steps

    q = reduce(ds.conjunctive, ms)
    yag = result(*ds.yager(ms, theta), theta)
    yag["q"] = table({A: v for A, v in q.items() if A}, theta)

    n = len(ms)
    avg = {}
    for m in ms:
        for A, v in m.items():
            avg[A] = avg.get(A, 0) + v / n
    msteps, run = [], dict(avg)
    try:
        for i in range(n - 1):
            qq = ds.conjunctive(run, avg)
            K = qq.get(frozenset(), 0)
            raw = {A: v for A, v in qq.items() if A}
            run, _ = ds._normalize(qq)
            msteps.append({"title": f"m̄ ⊕ m̄ (ke-{i + 1})", "K": K, "raw": table(raw, theta), "masses": table(run, theta)})
    except ValueError:
        pass  # K=1; combine() di bawah mengembalikan Θ
    mur = result(*ds.combine(ms, "murphy"), theta)
    mur.update(avg=table(avg, theta), steps=msteps)

    out.update(dempster=dem, yager=yag, murphy=mur)
    return out
