# Waskita — Rancangan Realisasi (2026-11-30)

## Tujuan
Mini-SIEM yang membaca log SSH + nginx dari 1 VPS, menggabungkan bukti dengan
Dempster-Shafer (Dempster / Yager / Murphy), dan menghasilkan insiden berskor.
Dosen menuntut angka (recall, precision, F1, alert reduction) → butuh data berlabel.

## Keputusan
- Waskita jalan di **laptop (WSL)**. Log VPS ditarik: `ssh mc tail -F ...` (VPS tidak diubah untuk ini).
- Data berlabel = serangan sendiri ke VPS. Label per IP sumber:
  - penyerang: laptop (`103.241.206.129`)
  - user normal: skrip di VPS dari `127.0.0.x`
  - botnet: container kecil di VPS (`172.17.0.x`)
  - bot internet: tidak masuk F1, dilaporkan terpisah ("liar").
- Minecraft dimatikan selama ambil data (backup: `/opt/minecraft/backups/`).
- Satu aplikasi Python: mesin + CLI (`replay`, `live`) + dashboard FastAPI + SQLite.

## Pendekatan yang ditimbang
1. **Aplikasi Python tunggal di laptop (dipilih)** — kode sama untuk angka & demo.
2. Wazuh/ELK + modul DS — terlalu berat untuk RAM 8 GB, DS tenggelam.
3. Waskita di VPS — bentrok RAM dengan Minecraft, user memilih laptop.

## Alur
parser → evidence extractor (jendela waktu per IP sumber & target) → DS engine
(massa, discounting α=2^(-Δt/τ), 3 aturan dihitung sekaligus) → correlator
(insiden per IP, tahap R→BF→C tidak turun) → prioritizer → SQLite → web.

Semua 3 aturan dihitung untuk setiap insiden; aturan aktif (default Murphy)
menentukan keputusan. Satu replay = data untuk membandingkan ketiganya.

## Web UI (localhost:8000)
- Ringkasan: event, bukti (= alert B0), insiden, alert reduction.
- Daftar insiden: prioritas, kelas, IP, Bel, tahap.
- Detail insiden: bukti + kontribusi, tabel massa per aturan.
- **Lab Perhitungan** (opsional, penjelas): input bukti → langkah K, normalisasi,
  Bel, BetP untuk Dempster/Yager/Murphy berdampingan. Contoh proposal terisi otomatis.

## Fase
1. Inti + CLI + web, diuji dengan log asli VPS. ← sekarang
2. Lab: akun `labuser` (sshd `Match` hanya dari IP lab), DVWA via nginx `/dvwa/`,
   user-sim, bot container, orkestrator serangan → `labels.csv`.
3. Estimasi massa dari data latih, evaluasi B0/B1/3 aturan, ablasi.
4. Telegram (terakhir).

## Sisa untuk builder
Ambang indikator & massa awal = tabel manual (`waskita/masses.py`), dikalibrasi di fase 3.
Ambang tahap (proposal hal. 23 kosong): pakai BetP(kelas) ≥ 0,3.
