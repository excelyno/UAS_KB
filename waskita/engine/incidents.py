"""Pengelola insiden: slot bukti per IP, decay waktu, kombinasi DS, tahap, prioritas."""
from __future__ import annotations

import itertools
import math
import random
from dataclasses import dataclass, field

from .. import config as cfg
from . import ds
from .evidence import Evidence

STATUS_LABEL = {"quiet": "Tenang", "watch": "Pantau", "open": "Terbuka", "closed": "Ditutup"}


@dataclass
class Slot:
    etype: str
    level: int
    s: float
    focal: int
    t_obs: float
    first_seen: float
    value: float
    detail: str
    samples: list[str]
    alpha: float = 1.0
    contrib: float = 0.0


@dataclass
class Incident:
    id: int
    ip: str
    opened_at: float
    status: str = "quiet"
    shown: bool = False
    slots: dict[str, Slot] = field(default_factory=dict)
    stage: str | None = None
    history: list[dict] = field(default_factory=list)
    updated_at: float = 0.0
    closed_at: float | None = None
    low_since: float | None = None
    mass: dict[int, float] = field(default_factory=lambda: {ds.THETA: 1.0})
    conflict: float = 0.0
    m: dict[str, dict[str, float]] = field(default_factory=dict)
    att_bel: float = 0.0
    att_pl: float = 0.0
    top: str = "N"
    priority: str = "-"
    score: float = 0.0
    label: str | None = None
    note: str = ""
    version: int = 0
    computed_at: float = 0.0
    _sig: tuple = ()

    @property
    def stage_rank(self) -> int:
        return cfg.STAGE_RANK.get(self.stage, 0) if self.stage else 0

    def active_slots(self) -> list[Slot]:
        return sorted(self.slots.values(), key=lambda s: (s.t_obs, s.etype))


class IncidentManager:
    def __init__(self, mass_table: dict, variant: str = "dempster") -> None:
        self.mass_table = mass_table
        self.variant = variant
        self.incidents: dict[int, Incident] = {}
        self.by_ip: dict[str, int] = {}
        self.next_id = 1

    # ------------------------------------------------------------------
    def mass_for(self, etype: str, level: int) -> tuple[int, float] | None:
        entry = self.mass_table["evidence"].get(etype)
        if not entry:
            return None
        levels = entry["s"]
        s = levels[min(level, len(levels)) - 1]
        return ds.mask(entry["focal"]), float(s)

    def is_clean(self, ip: str) -> bool:
        iid = self.by_ip.get(ip)
        if iid is None:
            return True
        inc = self.incidents[iid]
        return inc.status in ("quiet", "closed") and inc.att_bel < cfg.CLOSE_BEL

    def _incident_for(self, ip: str, now: float) -> Incident:
        iid = self.by_ip.get(ip)
        if iid is not None:
            inc = self.incidents[iid]
            if inc.status != "closed":
                return inc
            if inc.closed_at is not None and now - inc.closed_at <= cfg.REOPEN_WITHIN_S:
                inc.status = "quiet"
                inc.closed_at = None
                inc.low_since = None
                inc.history.append({"event": "dibuka ulang", "ts": now})
                return inc
        inc = Incident(id=self.next_id, ip=ip, opened_at=now, updated_at=now)
        self.next_id += 1
        self.incidents[inc.id] = inc
        self.by_ip[ip] = inc.id
        return inc

    # ------------------------------------------------------------------
    def on_evidence(self, ev: Evidence, now: float) -> Incident | None:
        mf = self.mass_for(ev.etype, ev.level)
        if mf is None:
            return None
        focal, s = mf
        inc = self._incident_for(ev.ip, now)
        old = inc.slots.get(ev.etype)
        if old is None or ev.level >= old.level:
            inc.slots[ev.etype] = Slot(
                etype=ev.etype, level=ev.level, s=s, focal=focal, t_obs=ev.ts,
                first_seen=old.first_seen if old else ev.ts, value=ev.value,
                detail=ev.detail, samples=ev.samples or (old.samples if old else []),
            )
        inc.updated_at = now
        self.recompute(inc, now)
        return inc

    def tick(self, now: float) -> list[Incident]:
        changed = []
        for inc in list(self.incidents.values()):
            if inc.status == "closed":
                continue
            if self.recompute(inc, now):
                changed.append(inc)
            if inc.status == "quiet" and not inc.slots and not inc.shown:
                self.incidents.pop(inc.id, None)
                if self.by_ip.get(inc.ip) == inc.id:
                    self.by_ip.pop(inc.ip, None)
        return changed

    def set_variant(self, variant: str, now: float) -> None:
        self.variant = variant
        for inc in self.incidents.values():
            if inc.status != "closed":
                self.recompute(inc, now)

    # ------------------------------------------------------------------
    def _slot_masses(self, inc: Incident, now: float) -> list[tuple[Slot, ds.Mass]]:
        out = []
        for slot in inc.active_slots():
            tau = cfg.HALF_LIFE_MIN[cfg.CATALOG[slot.etype]["group"]] * 60
            a = 2 ** (-max(0.0, now - slot.t_obs) / tau)
            if a < cfg.SLOT_DROP_ALPHA:
                del inc.slots[slot.etype]
                continue
            slot.alpha = a
            out.append((slot, ds.discount(ds.simple(slot.focal, slot.s), a)))
        return out

    def recompute(self, inc: Incident, now: float) -> bool:
        inc.computed_at = now
        pairs = self._slot_masses(inc, now)
        masses = [m for _, m in pairs]
        inc.mass, inc.conflict = ds.combine(masses, self.variant)
        inc.m = ds.measures(inc.mass)
        inc.att_bel = ds.bel(inc.mass, ds.ATTACK)
        inc.att_pl = ds.pl(inc.mass, ds.ATTACK)
        inc.top = max(ds.ORDER, key=lambda k: inc.m[k]["betp"])

        # Kontribusi leave-one-out untuk kelas akhir.
        target = ds.BIT[inc.top]
        base = ds.bel(inc.mass, target)
        for i, (slot, _) in enumerate(pairs):
            rest = masses[:i] + masses[i + 1:]
            m_wo, _ = ds.combine(rest, self.variant)
            slot.contrib = base - ds.bel(m_wo, target)

        # Tahap: hanya naik.
        for k in ds.ATTACK_ORDER:
            if inc.m[k]["bel"] >= cfg.STAGE_THRESHOLD[k] and cfg.STAGE_RANK[k] > inc.stage_rank:
                inc.stage = k
                inc.history.append({"stage": k, "ts": now})

        # Prioritas.
        inc.score = max(inc.m[k]["bel"] * cfg.PRIORITY_WEIGHT[k] for k in ds.ATTACK_ORDER)
        if inc.stage == "C" or inc.score >= cfg.PRIORITY_CUT["P1"]:
            inc.priority = "P1"
        elif inc.score >= cfg.PRIORITY_CUT["P2"]:
            inc.priority = "P2"
        elif inc.score >= cfg.PRIORITY_CUT["P3"]:
            inc.priority = "P3"
        else:
            inc.priority = "-"

        # Status. Insiden yang sudah Terbuka tetap Terbuka sampai syarat tutup terpenuhi.
        has_attack_slot = any(s.focal != ds.N for s in inc.slots.values())
        if inc.att_bel >= cfg.OPEN_BEL:
            inc.status = "open"
            inc.low_since = None
        elif inc.status in ("open", "watch"):
            if inc.att_bel < cfg.CLOSE_BEL:
                inc.low_since = inc.low_since or now
                if not inc.slots or now - inc.low_since >= cfg.CLOSE_AFTER_S:
                    inc.status = "closed"
                    inc.closed_at = now
            else:
                inc.low_since = None
        elif has_attack_slot and inc.att_pl >= cfg.WATCH_PL:
            inc.status = "watch"
        if inc.status in ("open", "watch"):
            inc.shown = True

        sig = (inc.status, inc.stage, inc.priority, round(inc.att_bel, 3), round(inc.conflict, 3),
               len(inc.slots), tuple(round(s.alpha, 2) for s in inc.slots.values()))
        if sig != inc._sig:
            inc._sig = sig
            inc.version += 1
            return True
        return False

    # ------------------------------------------------------------------
    def shapley(self, inc: Incident, now: float) -> dict[str, float]:
        """Nilai Shapley eksak per slot terhadap Bel kelas akhir."""
        pairs = [(s, ds.discount(ds.simple(s.focal, s.s), s.alpha)) for s in inc.active_slots()]
        n = len(pairs)
        if n == 0:
            return {}
        target = ds.BIT[inc.top]
        cache: dict[frozenset, float] = {}

        def value(idx: frozenset) -> float:
            if idx not in cache:
                ms = [pairs[i][1] for i in sorted(idx, key=lambda i: (pairs[i][0].t_obs, pairs[i][0].etype))]
                cache[idx] = ds.bel(ds.combine(ms, self.variant)[0], target) if ms else 0.0
            return cache[idx]

        phi = [0.0] * n
        if n <= 10:
            fact = math.factorial
            for k in range(n):
                others = [i for i in range(n) if i != k]
                for r in range(len(others) + 1):
                    w = fact(r) * fact(n - r - 1) / fact(n)
                    for combo in itertools.combinations(others, r):
                        sset = frozenset(combo)
                        phi[k] += w * (value(sset | {k}) - value(sset))
        else:
            rng = random.Random(inc.id)
            perms = 300
            for _ in range(perms):
                order = list(range(n))
                rng.shuffle(order)
                cur: frozenset = frozenset()
                for i in order:
                    nxt = cur | {i}
                    phi[i] += (value(nxt) - value(cur)) / perms
                    cur = nxt
        return {pairs[i][0].etype: phi[i] for i in range(n)}

    def narrative(self, inc: Incident, contrib: dict[str, float]) -> str:
        if not inc.slots:
            return f"IP {inc.ip} tidak punya bukti aktif."
        def f(x: float) -> str:
            return f"{x:.2f}".replace(".", ",")

        name = ds.NAME[inc.top]
        m = inc.m[inc.top]
        head = f"IP {inc.ip} dinilai {name} (Bel {f(m['bel'])}, Pl {f(m['pl'])}"
        if inc.stage:
            head += f", tahap {inc.stage_rank} dari 3"
        parts = [head + ")."]
        top = sorted(((v, k) for k, v in contrib.items() if v > 0.005 and k in inc.slots), reverse=True)[:2]
        if top:
            parts.append("Bukti terkuat: " + "; ".join(f"{inc.slots[k].detail} (+{f(v)})" for v, k in top) + ".")
        neg = [k for k, v in contrib.items() if v < -0.005 and k in inc.slots]
        if neg:
            parts.append(f"Bukti yang mengarah ke kelas lain dan menurunkan Bel {name}: "
                         + "; ".join(inc.slots[k].detail for k in neg) + ".")
        stages = [h for h in inc.history if "stage" in h]
        if len(stages) > 1:
            parts.append("Riwayat tahap: " + " → ".join(ds.NAME[h["stage"]] for h in stages) + ".")
        return " ".join(parts)
