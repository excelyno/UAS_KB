"""Aplikasi web Waskita (FastAPI) + penerima syslog TCP."""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import config as cfg
from ..engine import ds
from ..engine.core import Engine
from ..sim.runner import SimRunner
from ..sim.scenarios import SCENARIOS
from ..store import Store
from . import fmt

HERE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=HERE / "templates")
fmt.register(templates.env)

engine = Engine(Store(cfg.DATA_DIR / "waskita.db"))
state: dict = {"syslog_ok": False, "syslog_error": None, "connections": 0}


# ---------------------------------------------------------------------------
# Penerima syslog TCP (RFC 6587: framing baris baru atau octet-counting)
async def handle_syslog(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    peer_ip = peer[0] if peer else None
    if cfg.SYSLOG_ALLOW and peer_ip not in cfg.SYSLOG_ALLOW:
        writer.close()
        return
    state["connections"] += 1
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace")
            head, sep, rest = text.partition(" ")
            if sep and head.isdigit() and rest.startswith("<"):
                text = rest  # octet-counting: "123 <34>1 ..."
            engine.ingest(text, peer_ip)
    except (ConnectionError, asyncio.LimitOverrunError, ValueError):
        pass
    finally:
        state["connections"] -= 1
        writer.close()


async def ticker() -> None:
    last_flush = 0.0
    while True:
        await asyncio.sleep(1)
        engine.tick()
        if time.time() - last_flush >= 2:
            engine.flush()
            last_flush = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    server = None
    try:
        server = await asyncio.start_server(handle_syslog, cfg.SYSLOG_HOST, cfg.SYSLOG_PORT, limit=65536)
        state["syslog_ok"] = True
    except OSError as e:
        state["syslog_error"] = str(e)
    sim_host = "127.0.0.1" if cfg.SYSLOG_HOST in ("0.0.0.0", "") else cfg.SYSLOG_HOST
    app.state.sim = SimRunner(sim_host, cfg.SYSLOG_PORT)
    tick = asyncio.create_task(ticker())
    yield
    tick.cancel()
    await app.state.sim.shutdown()
    engine.flush()
    if server:
        server.close()


app = FastAPI(title="Waskita", lifespan=lifespan, docs_url="/api/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


def page(request: Request, name: str, **ctx) -> HTMLResponse:
    base = {"request": request, "nav": name.split("/")[0].removesuffix(".html"),
            "variant": engine.incidents.variant, "syslog": state, "port": cfg.SYSLOG_PORT}
    return templates.TemplateResponse(request, name, {**base, **ctx})


def overview_ctx() -> dict:
    counts = engine.counts()
    series = engine.minute_series(30)
    return {
        "eps": engine.eps(), "counts": counts, "total": engine.total,
        "incidents": engine.list_incidents("aktif")[:8], "watch": engine.list_incidents("pantau")[:5],
        "series": series, "series_max": max([p["count"] for p in series] + [1]),
        "sources": sorted(engine.sources.values(), key=lambda s: -s["last"]), "now": time.time(),
    }


# ---------------------------------------------------------------------------
# Halaman
@app.get("/", response_class=HTMLResponse)
async def overview(request: Request):
    return page(request, "overview.html", **overview_ctx())


@app.get("/f/overview", response_class=HTMLResponse)
async def overview_fragment(request: Request):
    return templates.TemplateResponse(request, "_overview.html", {"request": request, **overview_ctx()})


TABS = [("aktif", "Terbuka"), ("pantau", "Pantau"), ("ditutup", "Ditutup")]


def incidents_ctx(tab: str) -> dict:
    tab = tab if tab in dict(TABS) else "aktif"
    counts = engine.counts()
    return {"tab": tab, "tabs": TABS, "rows": engine.list_incidents(tab),
            "tab_counts": {"aktif": counts["open"], "pantau": counts["watch"]}, "now": time.time()}


@app.get("/insiden", response_class=HTMLResponse)
async def incidents(request: Request, tab: str = "aktif"):
    return page(request, "incidents.html", **incidents_ctx(tab))


@app.get("/f/insiden", response_class=HTMLResponse)
async def incidents_fragment(request: Request, tab: str = "aktif"):
    return templates.TemplateResponse(request, "_incidents.html", {"request": request, **incidents_ctx(tab)})


@app.get("/insiden/{iid}", response_class=HTMLResponse)
async def incident(request: Request, iid: int):
    inc = engine.get(iid)
    if inc is None:
        raise HTTPException(404, "Insiden tidak ditemukan")
    return page(request, "incident.html", inc=inc, now=time.time())


@app.get("/f/insiden/{iid}", response_class=HTMLResponse)
async def incident_fragment(request: Request, iid: int):
    inc = engine.get(iid)
    if inc is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "_incident.html", {"request": request, "inc": inc, "now": time.time()})


@app.post("/insiden/{iid}/label")
async def incident_label(iid: int, label: str = Form(...), note: str = Form("")):
    if label not in ("ack", "tp", "fp"):
        raise HTTPException(400)
    if not engine.set_label(iid, label, note[:500]):
        raise HTTPException(404)
    return RedirectResponse(f"/insiden/{iid}", status_code=303)


def sources_ctx(request: Request) -> dict:
    return {"sources": sorted(engine.sources.values(), key=lambda s: -s["last"]),
            "recent": list(engine.recent)[-30:][::-1], "errors": list(engine.errors)[-10:][::-1],
            "parse": engine.parse_status, "now": time.time()}


@app.get("/sumber", response_class=HTMLResponse)
async def sources(request: Request):
    host_ip = request.url.hostname or "IP_WASKITA"
    if host_ip in ("127.0.0.1", "localhost"):
        host_ip = "IP_WASKITA"
    return page(request, "sources.html", host_ip=host_ip, **sources_ctx(request))


@app.get("/f/sumber", response_class=HTMLResponse)
async def sources_fragment(request: Request):
    return templates.TemplateResponse(request, "_sources.html", {"request": request, **sources_ctx(request)})


def sim_ctx(request: Request) -> dict:
    sim: SimRunner = request.app.state.sim
    return {"scenarios": list(SCENARIOS.values()), "runs": sim.runs[::-1], "bg": sim.background_on,
            "bg_lines": sim.background_lines, "now": time.time()}


@app.get("/simulator", response_class=HTMLResponse)
async def simulator(request: Request):
    return page(request, "simulator.html", **sim_ctx(request))


@app.get("/f/simulator", response_class=HTMLResponse)
async def simulator_fragment(request: Request):
    return templates.TemplateResponse(request, "_runs.html", {"request": request, **sim_ctx(request)})


@app.post("/simulator/start")
async def simulator_start(request: Request, scenario: str = Form(...), ip: str = Form("")):
    request.app.state.sim.start(scenario, ip.strip() or None)
    return RedirectResponse("/simulator", status_code=303)


@app.post("/simulator/stop")
async def simulator_stop(request: Request, run_id: int = Form(...)):
    request.app.state.sim.stop(run_id)
    return RedirectResponse("/simulator", status_code=303)


@app.post("/simulator/background")
async def simulator_background(request: Request, on: str = Form(...)):
    request.app.state.sim.set_background(on == "1")
    return RedirectResponse("/simulator", status_code=303)


@app.get("/model", response_class=HTMLResponse)
async def model(request: Request):
    rows = []
    for etype, entry in engine.mass_table["evidence"].items():
        meta = cfg.CATALOG[etype]
        rows.append({"etype": etype, "name": meta["name"], "focal": ds.letters(ds.mask(entry["focal"])),
                     "s": entry["s"], "thresholds": cfg.THRESHOLDS.get(etype, []), "window": meta["window"],
                     "half_life": cfg.HALF_LIFE_MIN[meta["group"]]})
    return page(request, "model.html", rows=rows, table=engine.mass_table, variants=ds.VARIANTS,
                stage=cfg.STAGE_THRESHOLD, weights=cfg.PRIORITY_WEIGHT, cuts=cfg.PRIORITY_CUT,
                open_bel=cfg.OPEN_BEL, watch_pl=cfg.WATCH_PL, close_bel=cfg.CLOSE_BEL)


@app.post("/model/varian")
async def model_variant(variant: str = Form(...)):
    engine.set_variant(variant)
    return RedirectResponse("/model", status_code=303)


# ---------------------------------------------------------------------------
# API JSON dan SSE
@app.get("/api/incidents")
async def api_incidents(tab: str = "aktif"):
    return engine.list_incidents(tab)


@app.get("/api/incidents/{iid}")
async def api_incident(iid: int):
    inc = engine.get(iid)
    if inc is None:
        raise HTTPException(404)
    return inc


@app.get("/api/stats")
async def api_stats():
    return {"total": engine.total, "eps": engine.eps(), "counts": engine.counts(),
            "parse": engine.parse_status, "sources": list(engine.sources.values()),
            "syslog": {k: state[k] for k in ("syslog_ok", "syslog_error", "connections")}}


@app.post("/api/ingest")
async def api_ingest(request: Request):
    key = request.headers.get("x-api-key", "")
    if not cfg.INGEST_KEY or not hmac.compare_digest(key, cfg.INGEST_KEY):
        raise HTTPException(403, "API key salah atau WASKITA_INGEST_KEY belum diatur")
    body = await request.json()
    lines = body.get("lines", []) if isinstance(body, dict) else []
    if not isinstance(lines, list) or len(lines) > 5000:
        raise HTTPException(400, "lines harus daftar berisi paling banyak 5000 baris")
    peer = request.client.host if request.client else None
    result: dict[str, int] = {}
    for line in lines:
        st = engine.ingest(str(line), peer)
        result[st] = result.get(st, 0) + 1
    return result


@app.get("/api/stream")
async def stream(request: Request):
    async def gen():
        seen = -1
        idle = 0
        while not await request.is_disconnected():
            if engine.version != seen:
                seen = engine.version
                idle = 0
                yield f"event: update\ndata: {json.dumps({'v': seen})}\n\n"
            else:
                idle += 1
                if idle >= 15:
                    idle = 0
                    yield ": ping\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/healthz")
async def healthz():
    return JSONResponse({"ok": True, "syslog": state["syslog_ok"], "events": engine.total})


with contextlib.suppress(Exception):
    cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
