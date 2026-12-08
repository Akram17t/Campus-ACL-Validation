# Bukti pengujian Campus ACL

Dokumen ini mencatat pemeriksaan ulang pada **2 Desember 2026 (WIB)**.
Screenshot menampilkan halaman ringkasan yang dibentuk dari log dan JSON hasil
eksekusi. Berkas sumber disertakan agar angkanya dapat diperiksa.

## Tes lokal

**128 tes lulus** pada Python 3.12 di Windows, tanpa tes yang dilewati.
Tes mencakup validator YAML, renderer nftables, checker, konfigurasi topologi,
layanan loopback, baseline, deployer, verifier, skenario, dan runner eksperimen.

![128 tes lulus](evidence/01-unit-tests.png)

Sumber: [log lengkap](evidence/unit-tests-windows.txt) dan
[halaman ringkasan](evidence/01-unit-tests.html).
Baris `gagal TimeoutError` di log berasal dari tes jalur kegagalan yang diharapkan;
status akhir suite adalah `OK`.

Perbaikan pada pengujian ulang:

- Dependensi PyYAML dan Scapy dipasang ke `.venv` proyek.
- Pembuatan sertifikat HTTPS memakai konfigurasi OpenSSL kosong secara eksplisit.
  Ini mengatasi OpenSSL Windows yang menunjuk `openssl.cnf` bawaan yang tidak ada.
  Tes HTTPS juga memeriksa bahwa `OPENSSL_CONF` yang menunjuk file tidak ada
  tidak mengganggu sertifikat lab.

Ulangi dari root repo:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -B -m unittest discover -s tests -v
```

## Compiler dan checker offline

Compiler menghasilkan `ready`, checker menghasilkan `pass`, dan kebijakan kampus
diuraikan menjadi empat match layanan: HTTPS TCP, DNS UDP, DNS TCP, dan MQTT TCP.
ACL menerapkan default deny serta mengizinkan trafik balasan dengan conntrack.

![Compiler dan hasil checker offline](evidence/02-compiler-offline.png)

Eksperimen offline menjalankan **25 kebijakan × 10 pengulangan**:

| Ukuran kebijakan | Pengukuran | Checker TP / label | Regex TP / label | Positif palsu checker / regex |
| --- | --- | --- | --- | --- |
| 5 aturan | 50 | 50 / 50 | 0 / 50 | 0 / 0 |
| 10 aturan | 50 | 100 / 100 | 50 / 100 | 0 / 0 |
| 25 aturan | 50 | 100 / 100 | 50 / 100 | 0 / 0 |
| 50 aturan | 50 | 100 / 100 | 50 / 100 | 0 / 0 |
| 100 aturan | 50 | 100 / 100 | 50 / 100 | 0 / 0 |
| **Total** | **250** | **450 / 450** | **200 / 450** | **0 / 0** |

TP adalah label shadowing yang ditemukan dengan benar. Angka ini berlaku untuk
korpus proyek; pengujian offline tidak mengirim paket ke jaringan.
Sumber: [snapshot JSON](evidence/summary.json), [ACL keluaran](evidence/campus-acl.nft),
dan [halaman ringkasan](evidence/02-compiler-offline.html).
Run offline lokal: `results/experiments/20261202T133954Z-bzdvy2rm/`.

```powershell
.\.venv\Scripts\python -B -m src.compiler
.\.venv\Scripts\python -B -m experiments.run prepare
```

## Smoke test jaringan dan benchmark

Run `20261202T135322Z-r1tv5vze` dimulai pada **2 Desember 2026 pukul 20.53 WIB**
di Docker Desktop Linux x86_64, Containerlab 0.82.0. Ketiga image berhasil dibangun.
Smoke test kedua metode sudah selesai:

| Pemeriksaan | Otomatis | ACL acuan |
| --- | --- | --- |
| Baseline routing dan layanan | 30/30 lulus | 30/30 lulus |
| Deployment | applied, readback matched | applied, readback matched |
| Verifikasi paket | 7/7 lulus | 7/7 lulus |
| False accept / false reject / unknown | 0 / 0 / 0 | 0 / 0 / 0 |
| Pemulihan baseline | restored, matched | restored, matched |

![Hasil smoke test jaringan](evidence/03-network.png)

Sumber: [snapshot JSON](evidence/summary.json) dan
[halaman ringkasan](evidence/03-network.html). JSON lengkap masing-masing tahap
berada di `results/experiments/20261202T135322Z-r1tv5vze/{auto,manual}/smoke/`.

**Benchmark penuh dihentikan atas permintaan pengguna.** Empat percobaan sudah
selesai pada kebijakan lima aturan `rules-005-v1`, masing-masing menguji 24 kasus
dan 24.000 paket:

| Metode | Pengulangan | Kasus lulus | Paket terkirim | Deployment (ms) | Verifikasi (ms) |
| --- | --- | --- | --- | --- | --- |
| Otomatis | 1 | 24/24 | 24.000 | 579,226 | 92.288,533 |
| ACL acuan | 1 | 24/24 | 24.000 | 529,763 | 94.401,028 |
| Otomatis | 2 | 24/24 | 24.000 | 767,113 | 95.096,754 |
| ACL acuan | 2 | 24/24 | 24.000 | 521,208 | 93.721,024 |

Total hasil lengkap: **96.000 paket**, false accept **0/84.000**, false reject
**0/12.000**, dan unknown **0/96.000**. Ini hasil pilot pada satu ukuran kebijakan;
hasil tersebut belum mendukung kesimpulan performa untuk seluruh ukuran.

Percobaan kelima (otomatis, pengulangan 3) terputus saat penghentian dan tidak
dimasukkan ke metrik paket atau tabel di atas. `run.json` tetap berstatus `error`
dengan alasan `Eksperimen dihentikan sebelum selesai.` sesuai keluaran asli
runner. Status tersebut mencatat penghentian, bukan kegagalan ACL pada empat
percobaan lengkap. Pemulihan baseline berhasil dan **teardown berstatus `pass`**;
tidak ada container lab yang masih berjalan. Container runner berhenti dengan
exit code 2 dan dipertahankan untuk inspeksi log.

Saat persiapan, WSL sempat tidak merespons dan restart Docker timeout. Setelah
`wsl --shutdown` selesai, Docker Desktop dapat dimulai ulang, build runner
berhasil, dan smoke test lulus. [Catatan gangguan dan pemulihan](evidence/runtime-check.json)
disimpan agar kendala lingkungan dapat ditelusuri.

## Pengujian ulang dan audit runtime 8 Desember 2026

Pengujian dijalankan pada Docker Desktop Linux x86_64 di Windows dengan
Containerlab 0.82.0 dan nftables 1.1.3. Ketiga image dibangun ulang dari repo.

| Pemeriksaan | Hasil |
| --- | --- |
| Tes unit | 131 tes lulus |
| Eksperimen offline | 25 kebijakan, 250 pengukuran, checker 450/450, regex 200/450, positif palsu 0 |
| Smoke test otomatis | Baseline 30/30, deployment `applied` dan readback `matched`, verifier 7/7, pemulihan dan teardown berhasil |
| Smoke test ACL acuan | Baseline 30/30, deployment `applied` dan readback `matched`, verifier 7/7, pemulihan dan teardown berhasil |
| Audit runtime deployer | 34/34 pemeriksaan lulus |

Audit runtime dijalankan dari Windows terhadap lab yang tetap aktif. Pemeriksaan
mencakup:

- Matriks 12 akses setelah ACL: empat akses yang diizinkan menerima respons layanan
  yang benar, dan delapan akses lain ditolak dengan kenaikan counter `default-deny`.
  Delapan akses itu termasuk inisiasi balik Servers ke Staff, IoT ke HTTPS, dan
  Staff ke DNS/MQTT.
- Ping ICMP antar-VLAN tetap berhasil setelah ACL terpasang karena cakupan ACL
  hanya TCP/UDP.
- Pemasangan ulang di atas table yang sudah ada berstatus `applied`.
- Artefak dengan port yang diubah setelah kompilasi menghasilkan `mismatch`, lalu
  table sebelumnya dipulihkan dan layanan tetap dapat diakses.
- Artefak dengan aturan `accept` tambahan di luar kebijakan, berkomentar maupun
  tidak, menghasilkan `mismatch` dan dipulihkan.
- Kebijakan konflik membuat compiler berstatus `blocked`, dan deployer menolak
  tanpa mengubah router.
- Deny eksplisit memblokir akses dan menaikkan counter aturan tersebut, bukan
  counter `default-deny`.
- `--restore-baseline` menghapus table, bersifat idempoten, dan baseline kembali
  `ready` 30/30.
- Target router yang tidak ada berstatus `blocked` dengan kode `target_unreachable`.

Audit menemukan bahwa readback sebelumnya hanya memeriksa aturan dengan komentar ID
kebijakan, sehingga artefak dengan aturan `accept` tambahan tetap dilaporkan
`applied`. Readback kini menolak aturan `accept`/`drop` di luar kebijakan selain
aturan conntrack dan drop penutup. Setelah perbaikan, 26/26 ACL acuan pada
`experiments/manual/` tetap `matched`.

Uji negatif verifier juga dijalankan. Pada router tanpa table ACL, ketujuh kasus
berstatus `error` karena bukti counter tidak tersedia, bukan `pass`. Pada ACL yang
sengaja membuka Guest ke Servers HTTPS, kasus tersebut berstatus `fail` dan status
laporan `fail`.

Hasil mentah tersimpan lokal di `results/experiments/20261208T154344Z-auk4eepu/`
dan `results/audit/`.

## Menjalankan lab dari Windows

Docker Desktop harus memakai Linux containers. Runner Linux membawa Containerlab
0.82.0, GNU time, OpenSSL, dan dependensi Python proyek. Cara ini mengikuti
[panduan container resmi Containerlab](https://containerlab.dev/install/#container)
dan [panduan Windows](https://containerlab.dev/windows/#devcontainer).
Runner memerlukan akses Docker socket dan namespace host untuk membuat link lab.

Bangun image dari root repo:

```powershell
docker build -t campus-acl-router:1.0 -f topology/Dockerfile topology
docker build -t campus-acl-host:1.0 -f topology/Dockerfile.host topology
docker build -t campus-acl-runner:1.0 -f topology/Dockerfile.runner .
```

Jalankan smoke test pada kedua metode:

```powershell
powershell -NoProfile -File experiments/lab.ps1 -Mode smoke
```

Untuk pengujian lanjutan opsional, benchmark penuh menjalankan smoke test lebih dahulu, lalu 25 kebijakan ×
10 pengulangan × 2 metode × 24 kasus × 1.000 paket = **12 juta paket**.
Jalankan di latar belakang agar proses tetap berjalan setelah terminal ditutup:

```powershell
powershell -NoProfile -File experiments/lab.ps1 -Mode benchmark -Detached
docker inspect campus-acl-benchmark --format '{{.State.Status}} {{.State.ExitCode}}'
docker logs --tail 30 campus-acl-benchmark
```

`docker logs` dapat kosong selama runner masih bekerja; progres per percobaan
tersimpan di `results/experiments/<run>/run.json` dan subfolder masing-masing metode.
Status `running` belum merupakan hasil akhir. Setelah selesai, periksa status
`pass`, jumlah 500 pengulangan, metrik paket, dan `teardown.status: pass`.
Hasil mentah tetap lokal karena `results/` diabaikan Git.

Untuk menghentikan run, gunakan `docker stop --timeout 240 campus-acl-benchmark`.
Runner menangani SIGTERM dan mencoba memulihkan serta membersihkan lab.
Periksa `run.json` sesudah penghentian. Setelah hasil selesai diperiksa,
hapus container runner dengan `docker rm campus-acl-benchmark` sebelum mengulang.
Jaga Docker Desktop dan komputer tetap menyala selama benchmark.

Pada Linux native, gunakan perintah pada [README](../README.md#menjalankan-eksperimen).
Jangan menjalankan dua runner lab secara bersamaan karena nama node lab sama.
