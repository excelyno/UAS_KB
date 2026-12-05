"""Parser → bukti → insiden → web, pakai baris log buatan berformat asli."""
from fastapi.testclient import TestClient
from pytest import approx

from waskita.engine import Engine, connect
from waskita.parse import parse

AUTH = [f"Nov 29 10:00:{i:02d} vps sshd[{100 + i}]: Failed password for root from 6.6.6.6 port 4{i} ssh2"
        for i in range(10)] + [
    "Nov 29 10:00:30 vps sshd[200]: Accepted password for labuser from 6.6.6.6 port 50 ssh2",
    "Nov 29 10:01:00 vps sudo:  labuser : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    "Nov 29 10:05:00 vps sshd[300]: Accepted publickey for dev from 7.7.7.7 port 51 ssh2",
]
WEB = '9.9.9.9 - - [29/Nov/2026:10:02:00 +0000] "GET /dvwa/?id=1%27%20union%20select%201 HTTP/1.1" 200 5 "-" "sqlmap/1.8"'


def test_parse_formats():
    e = parse(AUTH[0], 2026)
    assert e["kind"] == "fail" and e["src"] == "6.6.6.6"
    assert parse(AUTH[11], 2026)["kind"] == "sudo"
    w = parse(WEB)
    assert w["status"] == 200 and w["path"].startswith("/dvwa") and w["method"] == "GET"
    assert parse("garbage") is None


def test_pipeline_and_web(tmp_path, monkeypatch):
    path = tmp_path / "w.db"
    eng = Engine(connect(str(path)))
    for ln in AUTH + [WEB]:
        eng.feed(parse(ln, 2026))
    eng.flush()
    inc = {r["key"]: r for r in eng.db.execute("SELECT * FROM incidents")}
    assert inc["6.6.6.6"]["stage"] == "C" and inc["6.6.6.6"]["priority"] in ("P1", "P2")
    assert inc["9.9.9.9"]["cls"] in ("W", "R")
    assert "7.7.7.7" not in inc  # login bersih = bukti Normal, bukan insiden

    monkeypatch.setenv("WASKITA_DB", str(path))
    from waskita.web import app
    c = TestClient(app)
    assert c.get("/").status_code == 200
    ov = c.get("/api/overview").json()
    assert ov["kpi"]["events"] == len(AUTH) + 1 and ov["chain"]["C"] >= 1
    assert sum(ov["timeline"]["ssh"]) == len(AUTH) and sum(ov["timeline"]["web"]) == 1
    assert "6.6.6.6" in c.get("/incidents").text and "ssh_fail_burst" in c.get("/alerts").text
    for rule in ("dempster", "yager", "murphy"):
        c.cookies.set("rule", rule)
        assert c.get(f"/incident/{inc['6.6.6.6']['id']}").status_code == 200
        assert c.get("/api/overview").json()["rule"] == rule
    assert c.get(f"/lab?incident={inc['6.6.6.6']['id']}").status_code == 200
    assert c.get("/incident/9999").status_code == 404


def test_api_lab_proposal_and_validation():
    from waskita.web import app
    c = TestClient(app)
    ev = lambda f, m: {"parts": [{"focal": f, "m": m}]}
    r = c.post("/api/lab", json={"ev": [ev(["BF"], .8), ev(["N"], .7), ev(["BF", "C"], .75)]}).json()
    assert r["dempster"]["bel"] == approx(0.8507, abs=1e-4)
    assert r["yager"]["bel"] == approx(0.285) and not r["yager"]["incident"]
    assert len(r["murphy"]["steps"]) == 2
    total = c.post("/api/lab", json={"ev": [ev(["N"], 1), ev(["BF"], 1)]}).json()
    assert "error" in total["dempster"]
    assert c.post("/api/lab", json={"ev": [{"parts": [{"focal": ["W"], "m": .9}, {"focal": ["R"], "m": .3}]}]}).status_code == 422
    assert c.post("/api/lab", json={"level": "target", "ev": [ev(["BF"], .5)]}).status_code == 422
