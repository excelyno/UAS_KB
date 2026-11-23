"""Konfigurasi Waskita: katalog bukti, ambang, tabel massa, pengaturan."""
from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("WASKITA_DATA", ROOT / "data"))
CONFIG_DIR = ROOT / "config"
MASS_TABLE_PATH = CONFIG_DIR / "mass_table.json"
SETTINGS_PATH = DATA_DIR / "settings.json"

HTTP_HOST = os.environ.get("WASKITA_HTTP_HOST", "0.0.0.0")
HTTP_PORT = int(os.environ.get("WASKITA_HTTP_PORT", "8000"))
SYSLOG_HOST = os.environ.get("WASKITA_SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.environ.get("WASKITA_SYSLOG_PORT", "5514"))
INGEST_KEY = os.environ.get("WASKITA_INGEST_KEY", "")
# IP yang boleh mengirim syslog. Kosong = semua boleh (mode lab).
SYSLOG_ALLOW = [ip for ip in os.environ.get("WASKITA_SYSLOG_ALLOW", "").split(",") if ip]

# Katalog bukti level IP. group menentukan waktu paruh decay.
CATALOG: dict[str, dict] = {
    "E1": {"name": "Laju gagal login SSH", "group": "fast", "window": "60 dtk"},
    "E2": {"name": "Password spraying", "group": "slow", "window": "10 mnt"},
    "E3": {"name": "Username tidak valid", "group": "slow", "window": "10 mnt"},
    "E4": {"name": "Pemindaian SSH", "group": "slow", "window": "10 mnt"},
    "E5": {"name": "Login sukses setelah gagal", "group": "compromise", "window": "30 mnt"},
    "E6": {"name": "Aktivitas sudo pasca-login", "group": "compromise", "window": "10 mnt"},
    "E7": {"name": "Banyak respons 404", "group": "fast", "window": "60 dtk"},
    "E8": {"name": "User-agent scanner", "group": "slow", "window": "10 mnt"},
    "E9": {"name": "Akses path sensitif", "group": "slow", "window": "10 mnt"},
    "E10": {"name": "Payload SQL injection", "group": "slow", "window": "10 mnt"},
    "E11": {"name": "Payload XSS", "group": "slow", "window": "10 mnt"},
    "E12": {"name": "Payload LFI", "group": "slow", "window": "10 mnt"},
    "E13": {"name": "Brute force login web", "group": "fast", "window": "60 dtk"},
    "E14": {"name": "Laju request tinggi", "group": "fast", "window": "10 dtk"},
    "E15": {"name": "Koneksi lambat", "group": "fast", "window": "60 dtk"},
    "N1": {"name": "Login dari IP dikenal", "group": "normal", "window": "7 hari"},
    "N2": {"name": "Salah ketik wajar", "group": "normal", "window": "10 mnt"},
}

# Ambang level per bukti: [L1, L2, L3]. Nilai awal dari dokumen rancangan.
THRESHOLDS: dict[str, list[float]] = {
    "E1": [5, 20, 60],
    "E2": [3, 10],
    "E3": [0.5],
    "E4": [1, 3],
    "E5": [5, 20],
    "E6": [1],
    "E7": [20, 100],
    "E8": [1],
    "E9": [1, 5],
    "E10": [1, 5],
    "E11": [1, 5],
    "E12": [1, 5],
    "E13": [10, 40],
    "E14": [200, 1000],
    "E15": [5, 20],
    "N1": [1],
    "N2": [1],
}

HALF_LIFE_MIN = {"fast": 5, "slow": 30, "compromise": 1440, "normal": 10}
SLOT_DROP_ALPHA = 0.05

STAGE_THRESHOLD = {"R": 0.5, "B": 0.5, "W": 0.5, "D": 0.5, "C": 0.4}
STAGE_RANK = {"R": 1, "B": 2, "W": 2, "D": 2, "C": 3}
PRIORITY_WEIGHT = {"R": 0.3, "W": 0.6, "B": 0.6, "D": 0.7, "C": 1.0}
PRIORITY_CUT = {"P1": 0.6, "P2": 0.4, "P3": 0.2}
OPEN_BEL = 0.3
WATCH_PL = 0.5
CLOSE_BEL = 0.2
CLOSE_AFTER_S = 30 * 60
REOPEN_WITHIN_S = 2 * 60 * 60

# Tabel massa manual v0: dipakai sampai ada hasil training.
DEFAULT_MASS_TABLE = {
    "version": "manual-v0",
    "source": "manual",
    "evidence": {
        "E1": {"focal": "B", "s": [0.5, 0.7, 0.85]},
        "E2": {"focal": "B", "s": [0.5, 0.7]},
        "E3": {"focal": "B", "s": [0.6]},
        "E4": {"focal": "R", "s": [0.5, 0.7]},
        "E5": {"focal": "C", "s": [0.6, 0.8]},
        "E6": {"focal": "C", "s": [0.7]},
        "E7": {"focal": "R", "s": [0.5, 0.7]},
        "E8": {"focal": "RW", "s": [0.7]},
        "E9": {"focal": "R", "s": [0.4, 0.7]},
        "E10": {"focal": "W", "s": [0.6, 0.85]},
        "E11": {"focal": "W", "s": [0.6, 0.85]},
        "E12": {"focal": "W", "s": [0.6, 0.85]},
        "E13": {"focal": "B", "s": [0.5, 0.75]},
        "E14": {"focal": "D", "s": [0.6, 0.85]},
        "E15": {"focal": "D", "s": [0.6, 0.8]},
        "N1": {"focal": "N", "s": [0.6]},
        "N2": {"focal": "N", "s": [0.7]},
    },
}


def load_mass_table() -> dict:
    if MASS_TABLE_PATH.exists():
        with MASS_TABLE_PATH.open(encoding="utf-8") as f:
            return json.load(f)
    return DEFAULT_MASS_TABLE


DEFAULT_SETTINGS = {"variant": "dempster"}


def load_settings() -> dict:
    try:
        with SETTINGS_PATH.open(encoding="utf-8") as f:
            return {**DEFAULT_SETTINGS, **json.load(f)}
    except (OSError, ValueError):
        return dict(DEFAULT_SETTINGS)


def save_settings(settings: dict) -> None:
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with SETTINGS_PATH.open("w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)
