"""Angka acuan = contoh perhitungan di proposal (hal. 25-27)."""
from pytest import approx

from waskita.ds import ATTACK, THETA, betp, bel, combine, discount, mass

F = frozenset
e1 = mass({"BF"}, 0.80)
e2 = mass({"N"}, 0.70)
e3 = mass({"BF", "C"}, 0.75)


def test_dua_bukti():
    m, K = combine([e1, e2], "dempster")
    assert K == approx(0.56) and m[F({"BF"})] == approx(0.5455, abs=1e-4)
    m, _ = combine([e1, e2], "yager")
    assert m[THETA] == approx(0.62) and bel(m, ATTACK) == approx(0.24)
    m, K = combine([e1, e2], "murphy")
    assert K == approx(0.28) and m[F({"N"})] == approx(0.4132, abs=1e-4)


def test_tiga_bukti():
    m, _ = combine([e1, e2, e3], "dempster")
    assert bel(m, ATTACK) == approx(0.8507, abs=1e-4)
    assert betp(m, "BF") == approx(0.7910, abs=1e-4)
    m, K = combine([e1, e2, e3], "yager")
    assert K == approx(0.665) and bel(m, ATTACK) == approx(0.285)
    assert betp(m, "BF") == approx(0.3758, abs=1e-4)
    m, _ = combine([e1, e2, e3], "murphy")
    assert m[F({"BF"})] == approx(0.5943, abs=2e-4)
    assert bel(m, ATTACK) == approx(0.7939, abs=2e-4)


def test_konflik_tinggi():
    a = {F({"W"}): 0.9, F({"R"}): 0.1}
    b = {F({"D"}): 0.9, F({"R"}): 0.1}
    m, K = combine([a, b], "dempster")
    assert K == approx(0.99) and m[F({"R"})] == approx(1.0)
    m, _ = combine([a, b], "yager")
    assert m[THETA] == approx(0.99)
    m, _ = combine([a, b], "murphy")
    assert m[F({"W"})] == approx(0.4880, abs=1e-4)


def test_discount_dan_konflik_total():
    d = discount(e1, 0.5)
    assert d[F({"BF"})] == approx(0.4) and d[THETA] == approx(0.6)
    m, K = combine([mass({"N"}, 1.0), mass({"BF"}, 1.0)], "dempster")
    assert K == 1.0 and m == {THETA: 1.0}
