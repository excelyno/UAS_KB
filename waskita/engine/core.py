"""Engine: baris log -> event -> bukti -> insiden. Satu instance per proses."""
from __future__ import annotations

import time
from collections import Counter, defaultdict, deque

from .. import config as cfg
from ..store import Store
from . import ds
from .evidence import Extractor
from .incidents import STATUS_LABEL, Incident, IncidentManager
from .parse import parse_line


class Engine:
    def __init__(self, store: Store | None = None) -> None:
        self.settings = cfg.load_settings()
        self.mass_table = cfg.load_mass_table()
        self.incidents = IncidentManager(self.mass_table, self.settings["variant"])
        self.extractor = Extractor(self.incidents.is_clean)
        self.store = store
        self.archive: dict[int, dict] = {}
        if store:
            for row in store.load():
                row["archived"] = True
                if row["status"] != "closed":
                    row["status"], row["status_label"] = "closed", STATUS_LABEL["closed"]
                self.archive[row["id"]] = row
            self.incidents.next_id = store.max_id() + 1

        self.started = time.time()
        self.total = 0
        self.parse_status: Counter = Counter()
        self.per_second: dict[int, int] = defaultdict(int)
        self.per_minute: dict[int, int] = defaultdict(int)
        self.sources: dict[str, dict] = {}
        self.recent: deque = deque(maxlen=200)
        self.errors: deque = deque(maxlen=50)
        self.ip_lines: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
        self.version = 0
        self._dirty_ids: set[int] = set()

    # ------------------------------------------------------------------
    def now(self) -> float:
        return time.time()

    def ingest(self, line: str, peer: str | None = None) -> str:
        now = self.now()
        ev, status = parse_line(line, now, default_host=peer or "unknown")
        self.parse_status[status] += 1
        if ev is None:
            if status not in ("ignored",):
                self.errors.append({"ts": now, "reason": status, "raw": line[:300], "peer": peer})
                self.version += 1
            return status
        # Timestamp yang jauh dari jam Waskita (zona waktu salah, jam tidak sinkron).
        if ev.ts - now > 300:
            self.parse_status["future_ts"] += 1
            self.errors.append({"ts": now, "reason": "future_ts", "raw": line[:300], "peer": peer})
            return "future_ts"
        if now - ev.ts > 86400:
            ev.flags.append("ts_adjusted")
            ev.ts = now

        self.total += 1
        sec = int(now)
        self.per_second[sec] += 1
        self.per_minute[sec // 60] += 1
        src = self.sources.setdefault(ev.host, {
            "host": ev.host, "first": now, "last": now, "ssh": 0, "web": 0, "peer": peer, "last_raw": ""})
        src["last"] = now
        src[ev.source] += 1
        src["peer"] = peer or src["peer"]
        src["last_raw"] = ev.raw[:300]
        self.recent.append({"ts": ev.ts, "host": ev.host, "source": ev.source, "raw": ev.raw[:400]})

        for evidence in self.extractor.process(ev):
            inc = self.incidents.on_evidence(evidence, now)
            if inc:
                self._dirty_ids.add(inc.id)
        if ev.src_ip:
            self.ip_lines[ev.src_ip].append(ev.raw[:400])
        self.version += 1
        return status

    def tick(self) -> None:
        now = self.now()
        for inc in self.incidents.tick(now):
            self._dirty_ids.add(inc.id)
        cutoff_s = int(now) - 120
        for k in [k for k in self.per_second if k < cutoff_s]:
            del self.per_second[k]
        cutoff_m = int(now) // 60 - 120
        for k in [k for k in self.per_minute if k < cutoff_m]:
            del self.per_minute[k]
        if self._dirty_ids:
            self.version += 1

    def flush(self) -> None:
        if not self.store or not self._dirty_ids:
            return
        rows = []
        for iid in self._dirty_ids:
            inc = self.incidents.incidents.get(iid)
            if inc and inc.shown:
                rows.append(self.view(inc, detailed=False))
        self._dirty_ids.clear()
        self.store.save(rows)

    def set_variant(self, variant: str) -> None:
        if variant not in ds.VARIANTS:
            return
        self.settings["variant"] = variant
        cfg.save_settings(self.settings)
        self.incidents.set_variant(variant, self.now())
        self._dirty_ids.update(self.incidents.incidents)
        self.version += 1

    def set_label(self, iid: int, label: str, note: str) -> bool:
        inc = self.incidents.incidents.get(iid)
        if inc is not None:
            inc.label, inc.note = label, note
            self._dirty_ids.add(iid)
            self.version += 1
            return True
        row = self.archive.get(iid)
        if row is not None:
            row["label"], row["note"] = label, note
            if self.store:
                self.store.save([row])
            self.version += 1
            return True
        return False

    # ------------------------------------------------------------------
    def eps(self) -> float:
        now = int(self.now())
        return sum(self.per_second.get(now - i, 0) for i in range(1, 11)) / 10

    def minute_series(self, minutes: int = 30) -> list[dict]:
        cur = int(self.now()) // 60
        return [{"minute": (cur - i) * 60, "count": self.per_minute.get(cur - i, 0)}
                for i in range(minutes - 1, -1, -1)]

    def list_incidents(self, tab: str = "aktif") -> list[dict]:
        live = [self.view(i, detailed=False) for i in self.incidents.incidents.values() if i.shown]
        if tab == "ditutup":
            rows = [v for v in live if v["status"] == "closed"] + list(self.archive.values())
            return sorted(rows, key=lambda v: v["updated_at"], reverse=True)
        want = {"aktif": ("open",), "pantau": ("watch",)}.get(tab, ("open",))
        rows = [v for v in live if v["status"] in want]
        rank = {"P1": 0, "P2": 1, "P3": 2, "-": 3}
        return sorted(rows, key=lambda v: (rank[v["priority"]], -v["updated_at"]))

    def counts(self) -> dict:
        c = Counter()
        for i in self.incidents.incidents.values():
            if i.status == "open":
                c["open"] += 1
                c[i.priority] += 1
            elif i.status == "watch":
                c["watch"] += 1
        return c

    def get(self, iid: int) -> dict | None:
        inc = self.incidents.incidents.get(iid)
        if inc is not None and inc.shown:
            return self.view(inc, detailed=True)
        return self.archive.get(iid)

    # ------------------------------------------------------------------
    def view(self, inc: Incident, detailed: bool) -> dict:
        now = self.now()
        contrib = self.incidents.shapley(inc, now) if detailed else {s.etype: s.contrib for s in inc.slots.values()}
        slots = []
        for s in sorted(inc.slots.values(), key=lambda s: -contrib.get(s.etype, 0.0)):
            slots.append({
                "etype": s.etype, "name": cfg.CATALOG[s.etype]["name"], "level": s.level,
                "s": s.s, "focal": ds.letters(s.focal), "alpha": s.alpha, "age": max(0.0, now - s.t_obs), "t_obs": s.t_obs,
                "value": s.value, "detail": s.detail, "contrib": contrib.get(s.etype, 0.0),
                "samples": s.samples, "window": cfg.CATALOG[s.etype]["window"],
            })
        history = [
            {**h, "name": ds.NAME[h["stage"]] if "stage" in h else h.get("event", "")}
            for h in inc.history
        ]
        return {
            "id": inc.id, "ip": inc.ip, "status": inc.status, "status_label": STATUS_LABEL[inc.status],
            "priority": inc.priority, "score": inc.score, "top": inc.top, "top_name": ds.NAME[inc.top],
            "stage": inc.stage, "stage_name": ds.NAME[inc.stage] if inc.stage else None,
            "stage_rank": inc.stage_rank, "history": history,
            "opened_at": inc.opened_at, "updated_at": inc.updated_at, "closed_at": inc.closed_at,
            "att_bel": inc.att_bel, "att_pl": inc.att_pl, "conflict": inc.conflict,
            "uncertainty": inc.mass.get(ds.THETA, 0.0),
            "classes": [{"k": k, "name": ds.NAME[k], **inc.m[k]} for k in ds.ORDER] if inc.m else [],
            "slots": slots,
            "narrative": self.incidents.narrative(inc, contrib),
            "label": inc.label, "note": inc.note, "variant": self.incidents.variant,
            "lines": list(self.ip_lines.get(inc.ip, []))[-20:] if detailed else [],
            "archived": False,
            "computed_at": inc.computed_at,
        }
