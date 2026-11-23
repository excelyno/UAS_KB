# Waskita

Deteksi serangan dari log server (SSH, sudo, Nginx) memakai **teori Dempster-Shafer**.
Waskita membaca log yang masuk, mengumpulkan petunjuk per IP, lalu menyimpulkan: IP ini sedang **apa** dan **seberapa yakin** kita.

## Cara kerja

```
log syslog ──► parse ──► bukti (E1..E15, N1..N2) ──► gabung (Dempster-Shafer) ──► insiden + prioritas
```

1. **Parse**: baris log diubah jadi event (siapa, dari IP mana, melakukan apa).
2. **Bukti**: pola mencurigakan dihitung per IP. Contoh: banyak gagal login SSH (E1), payload SQL injection (E10), request terlalu cepat (E14). Ada juga bukti "normal" (N1, N2) yang menurunkan kecurigaan.
3. **Gabung**: semua bukti satu IP digabung jadi satu kesimpulan.
4. **Insiden**: kalau keyakinan cukup tinggi, insiden dibuka dan diberi prioritas P1–P3.

### Dempster-Shafer, versi gampang

Bayangkan tiap bukti adalah saksi. Saksi tidak harus yakin 100%.

> Saksi "gagal login 30x" bilang: *"70% ini Brute Force, 30% saya tidak tahu."*

Bagian "tidak tahu" itu penting: Waskita tidak memaksa menebak kalau buktinya lemah. Makin banyak saksi yang sepakat, makin tinggi keyakinannya. Kalau saksi saling bertentangan, konflik itu dihitung dan terlihat di dashboard.

Kemungkinan kelas untuk setiap IP:

| Kode | Kelas | Contoh |
|------|-------|--------|
| N | Normal | pengguna salah ketik password lalu berhasil |
| R | Recon | nmap, nikto, akses `/.env` |
| B | Brute Force | hydra, password spraying |
| C | Compromise | brute force lalu berhasil masuk dan menjalankan `sudo` |
| W | Web Attack | SQLi, XSS, LFI |
| D | DoS | ratusan request per detik dari satu IP |

Bukti lama makin melemah seiring waktu (*decay*), jadi IP yang sudah berhenti menyerang perlahan kembali tenang.

Ada 3 aturan penggabungan yang bisa diganti dari halaman **Model**:
- **Dempster**: aturan klasik, konflik dibuang.
- **Yager**: konflik dianggap "tidak tahu", lebih hati-hati.
- **Murphy**: bukti dirata-rata dulu, tahan terhadap satu bukti yang menyimpang.

## Menjalankan

Butuh Python 3.11+.

```bash
pip install -r requirements.txt
python -m waskita
```

- Dashboard: http://localhost:8000
- Penerima syslog TCP: port `5514`

### Coba tanpa server sungguhan

Buka menu **Simulator** di dashboard, atau lewat terminal:

```bash
python -m waskita.sim --list                        # lihat skenario
python -m waskita.sim bruteforce --to 127.0.0.1:5514
python -m waskita.sim normal --seconds 120          # trafik normal
```

Ada 10 skenario serangan dan 2 skenario "jebakan" (aktivitas normal yang mirip serangan) untuk menguji apakah Waskita bisa membedakannya.

### Kirim log dari server Linux

Arahkan rsyslog ke Waskita, misalnya di `/etc/rsyslog.d/90-waskita.conf`:

```
*.* @@IP_WASKITA:5514
```

## Halaman dashboard

| Halaman | Isi |
|---------|-----|
| Ringkasan | jumlah event, insiden aktif, grafik trafik |
| Insiden | daftar IP mencurigakan, kelas, prioritas, bukti, dan contoh log |
| Sumber | server yang mengirim log dan baris yang gagal dibaca |
| Simulator | jalankan skenario serangan dari browser |
| Model | katalog bukti, ambang, dan pilihan aturan penggabungan |

Analis bisa memberi label benar/salah pada insiden. Riwayat disimpan di SQLite (`data/waskita.db`).

## Konfigurasi

Lewat environment variable:

| Variabel | Default | Fungsi |
|----------|---------|--------|
| `WASKITA_HTTP_PORT` | `8000` | port dashboard |
| `WASKITA_SYSLOG_PORT` | `5514` | port syslog TCP |
| `WASKITA_SYSLOG_ALLOW` | kosong (semua) | daftar IP pengirim yang diizinkan, pisah koma |
| `WASKITA_INGEST_KEY` | kosong | API key untuk `POST /api/ingest` |
| `WASKITA_DATA` | `data/` | folder database dan pengaturan |

Ambang dan bobot bukti ada di `waskita/config.py`.

## Struktur

```
waskita/
├── engine/
│   ├── parse.py      # baca log syslog, OpenSSH, sudo, Nginx
│   ├── evidence.py   # ubah event jadi bukti E1..E15, N1..N2
│   ├── ds.py         # matematika Dempster-Shafer
│   ├── incidents.py  # decay, tahap serangan, prioritas, buka/tutup insiden
│   └── core.py       # menyatukan semuanya
├── sim/              # simulator serangan
├── web/              # dashboard FastAPI + template
├── config.py         # katalog bukti dan ambang
└── store.py          # penyimpanan SQLite
tests/                # unit test + uji end-to-end
```

## Testing

```bash
pytest                                              # unit test
python tests/e2e/run_e2e.py --out snapshot.json     # end-to-end (Waskita harus jalan)
```
