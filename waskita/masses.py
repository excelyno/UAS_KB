"""Tabel massa manual per indikator: (himpunan fokus, m(A), waktu paruh detik).

Ini tabel pembanding "manual" di proposal. Fase 3 menggantinya dengan estimasi
dari data latih: s = min(0.95, (k+1)/(n+2) * n/(n+λ)), lihat `estimate()`.
"""
MIN, HOUR = 60, 3600

TABLE = {
    # SSH, level IP
    "ssh_fail_burst":        ({"BF"}, 0.80, 30 * MIN),
    "ssh_user_spray":        ({"BF"}, 0.60, 30 * MIN),
    "ssh_scan":              ({"R"}, 0.50, 30 * MIN),
    "ssh_accept_after_fail": ({"BF", "C"}, 0.75, 24 * HOUR),
    "ssh_sudo_after_bf":     ({"C"}, 0.85, 24 * HOUR),
    "ssh_accept_clean":      ({"N"}, 0.60, 30 * MIN),
    # Web, level IP
    "web_404_burst":         ({"R"}, 0.60, 30 * MIN),
    "web_scanner_ua":        ({"R", "W"}, 0.70, 1 * HOUR),
    "web_payload":           ({"W"}, 0.80, 1 * HOUR),
    "web_login_burst":       ({"BF"}, 0.70, 30 * MIN),
    "web_rate":              ({"D"}, 0.70, 5 * MIN),
    "web_normal":            ({"N"}, 0.40, 30 * MIN),
    # Web, level target (frame {N, D})
    "tgt_rate":              ({"D"}, 0.70, 5 * MIN),
    "tgt_5xx":               ({"D"}, 0.60, 5 * MIN),
    "tgt_slow":              ({"D"}, 0.70, 5 * MIN),
    "tgt_many_src":          ({"D"}, 0.50, 5 * MIN),
}

LAMBDA = 10


def estimate(k, n, lam=LAMBDA):
    """Massa dari data latih: k kemunculan berlabel A dari n kemunculan bukti."""
    return min(0.95, (k + 1) / (n + 2) * n / (n + lam)) if n else 0.0
