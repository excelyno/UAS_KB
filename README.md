# Waskita — Mini-SIEM Dempster-Shafer

Log SSH + nginx dari VPS → bukti → gabung Dempster / Yager / Murphy → insiden berskor.
Rancangan: `docs/design.md`.

## Pasang (sekali, di WSL)
```bash
python3 -m venv ~/.venvs/waskita
~/.venvs/waskita/bin/pip install -r requirements.txt
alias waskita='~/.venvs/waskita/bin/python -m waskita'
```

## Pakai (dari folder proyek di WSL)
```bash
waskita replay --reset data/sample/auth.log data/sample/access.log   # proses log rekaman
waskita live                                                          # tarik log VPS (ssh mc tail -F)
waskita web                                                           # dashboard → http://localhost:9999
waskita --rule yager replay --reset ...                               # ganti aturan aktif
```
`live` dan `web` dijalankan di dua terminal berbeda, memakai `--db` yang sama (default `waskita.db`).

## Tes
```bash
~/.venvs/waskita/bin/python -m pytest -q tests
```
`tests/test_ds.py` memeriksa semua angka contoh perhitungan di proposal.

## Struktur
- `waskita/parse.py` — baris log → event
- `waskita/evidence.py` — event → bukti (jendela waktu, ambang)
- `waskita/masses.py` — tabel massa manual + rumus estimasi dari data latih
- `waskita/ds.py` — Dempster-Shafer (massa, discounting, 3 aturan, Bel/Pl/BetP)
- `waskita/engine.py` — korelasi insiden, tahap R→BF→C, prioritas, SQLite
- `waskita/web.py` + `templates/` — dashboard & Lab Perhitungan

## Lab serangan & evaluasi berangka (Fase 2–3)
Semua penyerang, bot, dan user normal berjalan sebagai container di VPS pada jaringan
`labnet` (172.30.0.0/16), masing-masing dengan IP sendiri — jadi label = kelas pemilik IP.
Laptop yang mengatur lewat `ssh mc`. `labuser` (password lemah) hanya bisa login password
dari dalam labnet; DVWA hanya lewat nginx `/dvwa/` untuk 172.30.0.0/16. Root (kunci) tak diubah.
```bash
python3 lab/orchestrate.py setup          # kirim lab ke VPS + pasang (idempoten)
python3 lab/orchestrate.py run 1 2 3 4 5 6 7 8   # 8 sesi: 1-4 latih, 5 validasi, 6-8 uji
python3 lab/orchestrate.py teardown       # bongkar akun/aturan/container lab
```
Tiap sesi: user normal latar + skenario R/BF/C/W/D + aktivitas normal mirip-serangan.
Label → `data/sessions/labels.csv`; log sesi → `data/sessions/sNN/`.
```bash
~/.venvs/waskita/bin/python -m waskita.evaluate   # → data/results.md + data/results.json
```
Menghasilkan tabel: Waskita vs baseline B0/B1 (recall, precision, Macro-F1, FP/jam,
reduksi alert, time-to-detect), perbandingan Dempster/Yager/Murphy (+ subset konflik tinggi,
uji McNemar), ablasi, sensitivitas, dan kinerja. Massa diestimasi dari data latih; ambang Bel
dan λ dikalibrasi di sesi validasi lalu dibekukan sebelum uji.

## Struktur lab
- `lab/Dockerfile` + `lab/files/` — image penyerang (nmap/hydra/sqlmap/…), `usersim.py` (user normal), `slowloris.py`
- `lab/setup_vps.sh` / `teardown_vps.sh` — pasang/bongkar di VPS (validasi `sshd -t`, `nginx -t` sebelum reload)
- `lab/orchestrate.py` — jalankan sesi dari laptop, catat label, ambil log
- `waskita/evaluate.py` — hitung semua metrik dari data berlabel
