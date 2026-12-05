"""Evaluasi ujung-ke-ujung pada 3 sesi buatan (latih, validasi, uji)."""
import importlib
import json
from datetime import datetime, timezone

T0 = 1795000000  # 2026-11-19


def syslog(ts, msg):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%b %d %H:%M:%S") + f" vps sshd[1]: {msg}\n"


def nginx(ts, ip, path, st=200):
    t = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{t}] "GET {path} HTTP/1.1" {st} 5 "-" "Mozilla/5.0"\n'


def make_session(root, s, split):
    t, bf, web, nrm = T0 + s * 10000, f"172.30.{s}.1", f"172.30.{s}.2", f"172.30.{s}.200"
    auth = [syslog(t + i, f"Failed password for root from {bf} port 1 ssh2") for i in range(12)]
    auth += [syslog(t + 300, f"Accepted password for labuser from {nrm} port 2 ssh2")]
    acc = [nginx(t + 100 + i, web, "/dvwa/?id=1%27%20union%20select%201") for i in range(3)]
    acc += [nginx(t + 400 + i * 20, nrm, "/") for i in range(8)]
    d = root / f"s{s:02d}"
    d.mkdir(parents=True)
    (d / "auth.log").write_text("".join(auth))
    (d / "access.log").write_text("".join(acc))
    return [[s, split, "BF_ssh", "BF", bf, t, t + 20], [s, split, "W_sqli", "W", web, t + 100, t + 110],
            [s, split, "normal_bg", "N", nrm, t - 60, t + 700]]


def test_evaluate_end_to_end(tmp_path, monkeypatch):
    root = tmp_path / "sessions"
    rows = make_session(root, 1, "train") + make_session(root, 2, "val") + make_session(root, 3, "test")
    (root / "labels.csv").write_text("session,split,scenario,cls,ips,start,end\n"
                                     + "".join(",".join(map(str, r)) + "\n" for r in rows))
    monkeypatch.setenv("WASKITA_SESSIONS", str(root))
    import waskita.evaluate as ev
    ev = importlib.reload(ev)
    ev.main()
    res = json.loads((tmp_path / "results.json").read_text())
    m = res["main"]["murphy"]
    assert m["n_instances"] == 2 and m["recall"] == 1.0 and m["fp_per_hour"] == 0
    assert res["masses"]["ssh_fail_burst"]["focal"] == ["BF"]
    assert res["b0"]["alerts_b0"] >= res["main"]["murphy"]["alerts_out"]
    assert (tmp_path / "results.md").read_text().count("| Waskita") == 3
