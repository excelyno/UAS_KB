import itertools
import random

import pytest

from waskita.engine import ds
from waskita.engine.ds import ATTACK, B, C, N, R, THETA


def approx(x, tol=1e-3):
    return pytest.approx(x, abs=tol)


def test_contoh_6_5_dempster():
    ms = [ds.simple(R, 0.6), ds.simple(B, 0.7), ds.simple(B, 0.5)]
    m, _ = ds.combine(ms, "dempster")
    assert m[R] == approx(0.184)
    assert m[B] == approx(0.694)
    assert m[THETA] == approx(0.122)
    assert ds.pl(m, B) == approx(0.816)
    assert ds.betp(m, B) == approx(0.714)
    assert ds.bel(m, ATTACK) == approx(0.878)


@pytest.mark.parametrize("variant,exp", [
    ("dempster", {N: 0.533, B: 0.200, C: 0.133, THETA: 0.133, "att": 0.333}),
    ("yager", {N: 0.160, B: 0.060, C: 0.280, THETA: 0.500, "att": 0.340}),
    ("murphy", {N: 0.419, B: 0.271, C: 0.209, THETA: 0.101, "att": 0.481}),
])
def test_contoh_8_3_tiga_varian(variant, exp):
    ms = [ds.simple(B, 0.6), ds.simple(N, 0.8), ds.simple(C, 0.5)]
    m, _ = ds.combine(ms, variant)
    for k in (N, B, C, THETA):
        assert m.get(k, 0.0) == approx(exp[k])
    assert ds.bel(m, ATTACK) == approx(exp["att"])


def _random_masses(rng, n):
    return [ds.simple(rng.choice([N, R, B, C, ds.W, ds.D, R | ds.W]), rng.uniform(0.1, 0.95)) for _ in range(n)]


def test_jumlah_massa_satu_dan_bel_betp_pl():
    rng = random.Random(1)
    for _ in range(200):
        ms = _random_masses(rng, rng.randint(1, 6))
        for variant in ds.VARIANTS:
            m, _ = ds.combine(ms, variant)
            assert sum(m.values()) == approx(1.0, 1e-9)
            assert m.get(0, 0.0) == 0.0
            for k in ds.ORDER:
                bit = ds.BIT[k]
                assert ds.bel(m, bit) <= ds.betp(m, bit) + 1e-9 <= ds.pl(m, bit) + 2e-9


def test_dempster_tidak_bergantung_urutan():
    rng = random.Random(2)
    ms = _random_masses(rng, 5)
    base, _ = ds.combine(ms, "dempster")
    for perm in itertools.permutations(ms):
        m, _ = ds.combine(list(perm), "dempster")
        for k, v in base.items():
            assert m.get(k, 0.0) == approx(v, 1e-9)


def test_massa_vakum_netral():
    m1 = ds.simple(B, 0.7)
    m, k = ds.dempster(m1, {THETA: 1.0})
    assert m == pytest.approx(m1)
    assert k == 0.0


def test_discount_memindah_ke_theta():
    m = ds.discount(ds.simple(B, 0.8), 0.5)
    assert m[B] == approx(0.4)
    assert m[THETA] == approx(0.6)
