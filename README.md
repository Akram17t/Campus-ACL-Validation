# Campus ACL Validation

Proyek tugas besar Software Defined Networking (SDN) untuk mengotomatisasi
pembuatan dan validasi aturan akses jaringan kampus berbasis VLAN.

Sistem yang dituju menerima kebijakan akses, menerjemahkannya menjadi ACL,
mendeteksi aturan yang bertentangan atau tertutupi, lalu menguji apakah perilaku
jaringan sesuai dengan kebijakan tersebut.

## Anggota kelompok

| Nama | NIM | Bagian |
| --- | --- | --- |
| Juan Oloando Simanungkalit | 13524032 | Checker konflik, shadowing, dan redundansi; layanan uji dan pemeriksaan baseline; deployer ACL ke router dengan readback dan pemulihan |
| Nashiruddin Akram | 13524090 | Spesifikasi alur dan format kebijakan; topologi Containerlab; validator YAML; compiler ACL nftables |
| Arghawisesa Dwinanda Arham | 13524100 | Skenario pengujian; verifier paket dengan Scapy; runner eksperimen dan laporan hasil |

## Status

Validator YAML, compiler nftables, checker, layanan lab, baseline, deployer,
dan verifier Scapy sudah tersedia. Runner memakai compiler proyek untuk jalur
otomatis dan ACL acuan untuk pembanding.

Hasil pengujian terakhir:

- **131 tes lokal lulus**, compiler berstatus `ready`, dan checker berstatus `pass`.
- Eksperimen offline pada 25 kebijakan: checker mendeteksi 450/450 label shadowing,
  linter regex 200/450, dan keduanya tanpa positif palsu.
- Smoke test jaringan pada Containerlab lulus untuk compiler proyek maupun ACL
  acuan: baseline 30/30, readback deployer cocok, verifier 7/7, dan pemulihan
  baseline berhasil.
- Audit runtime deployer lulus 34/34 pemeriksaan, termasuk rollback, penolakan
  artefak yang memuat aturan di luar kebijakan, dan pemulihan baseline.
- Benchmark lintas ukuran kebijakan baru berjalan sebagai pilot pada kebijakan lima
  aturan: 96.000 paket tanpa false accept, false reject, maupun hasil tidak pasti.

Lihat [laporan eksperimen](docs/experiment-report.md) dan
[bukti pengujian](docs/validation.md) untuk log, artefak ACL, hasil pengukuran,
serta panduan menjalankan lab dari PowerShell Windows.

![Hasil tes lokal](docs/evidence/01-unit-tests.png)

## Struktur repositori

```text
.
├── README.md
├── requirements.txt
├── .gitignore
├── topology/               # Topologi Containerlab dan konfigurasi router
│   ├── README.md
│   ├── Dockerfile          # Image Linux dengan tool routing dan nftables
│   ├── Dockerfile.host     # Image host uji dengan Python, OpenSSL, dan Scapy
│   ├── campus.clab.yml     # Router, switch VLAN, dan empat host uji
│   ├── baseline.py         # Pemeriksaan kesiapan lab sebelum ACL dipasang
│   ├── baseline.yaml       # Daftar host dan probe baseline
│   ├── lab/lab_tools.py    # Layanan HTTPS, DNS, MQTT, echo UDP, dan probe klien
│   └── vlans.yaml          # Inventaris VLAN dan subnet kampus
├── policies/
│   └── campus.yaml         # Kebijakan akses dalam YAML
├── src/
│   ├── compiler.py         # Kebijakan -> aturan ACL
│   ├── checker.py          # Deteksi konflik dan shadowing
│   ├── deployer.py         # Terapkan aturan ke router
│   ├── verifier.py         # Penilaian akses dan laporan Scapy
│   └── scapy_probe.py      # Worker paket di host sumber
├── tests/                  # Pengujian tanpa Containerlab
├── experiments/            # Skenario dan skrip eksperimen
├── results/                # Hasil pengukuran lokal (diabaikan Git)
└── docs/                   # Diagram dan dokumentasi
```

## Persiapan pengembangan

Gunakan Python 3.11 atau lebih baru. Dari direktori repositori:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Dependensi awal adalah PyYAML untuk membaca kebijakan dan Scapy untuk pengujian
paket. Containerlab beserta container runtime disiapkan terpisah pada lingkungan
Linux; lihat [rencana topologi](topology/README.md). Backend yang dipilih adalah
router Linux Debian 13 + nftables dengan image lokal `campus-acl-router:1.0` dan
deployment melalui Docker exec. Definisi image dan topologi dasar sudah tersedia;
ikuti panduan build, startup, uji routing, dan teardown di `topology/README.md`.
Pada Windows + Docker Desktop, gunakan [runner Linux dari PowerShell](docs/validation.md#menjalankan-lab-dari-windows).

## Validasi input dan pengujian

Setelah memasang `requirements.txt`, jalankan seluruh unit test:

```powershell
python -B -m unittest discover -s tests -v
```

Pembacaan input dari Python:

```python
from src.compiler import ValidationError, load_inputs

try:
    policy, inventory = load_inputs("policies/campus.yaml", "topology/vlans.yaml")
except ValidationError as error:
    print(error)  # Memuat file/field, kode, dan alasan kesalahan.
```

`load_inputs` mengembalikan `(policy, inventory)` tanpa mengubah data atau urutan
aturan. Validator berhenti pada kesalahan pertama, termasuk file tidak terbaca,
YAML tidak valid, key duplikat, dan pelanggaran format versi 1. Fungsi ini belum
menghasilkan ACL atau memeriksa konflik/shadowing. Tes berjalan tanpa Docker dan
tidak membuktikan konektivitas jaringan.

## Pemeriksaan konflik dan shadowing

Kompilasi kebijakan dan simpan laporan checker beserta artefak nftables.

```bash
python -B -m src.compiler
```

Compiler menghasilkan `results/compiled-acl.json`, `results/checker.json`,
dan `results/acl.nft` saat siap. Opsi dan format keluaran tersedia di
[arsitektur](docs/architecture.md#compiler--resultscompiled-acljson).

Untuk analisis checker saja, jalankan perintah berikut.

```powershell
python -B -m src.checker
```

Perintah di atas memvalidasi `policies/campus.yaml` dan `topology/vlans.yaml`, lalu
menulis `results/checker.json`. Status `blocked` muncul jika ada konflik tindakan.
Shadowing dan redundansi hanya berupa warning. Detail aturan analisis dan opsi
path ada di [arsitektur](docs/architecture.md#checker--resultscheckerjson).

## Menjalankan eksperimen

Siapkan korpus dan bandingkan checker dengan linter regex tanpa Docker.

```bash
python -B -m experiments.run prepare
```

Untuk menguji paket, gunakan host Linux dengan Docker aktif, Containerlab,
dan akses untuk membuat topologi. Bangun kedua image dari root repo. Runner
membuat lab sendiri, mengambil baseline, menguji akses, memulihkan router, dan
membersihkan topologi. Jalankan ketika nama container `clab-campus-acl-*` kosong.
Rincian jaringan ada di [panduan topologi](topology/README.md).
Pada macOS, jalankan runner dari lingkungan Linux seperti
[devcontainer Containerlab](https://containerlab.dev/macos/#devcontainer).

```bash
docker build -t campus-acl-router:1.0 -f topology/Dockerfile topology
docker build -t campus-acl-host:1.0 -f topology/Dockerfile.host topology
python -B -m experiments.run smoke --method manual
```

Jalur otomatis mengukur compiler dengan GNU time pada `/usr/bin/time`.

```bash
python -B -m experiments.run smoke
python -B -m experiments.run benchmark
```

Untuk renderer alternatif, `--compiler-argv` menerima array JSON argumen.
Sertakan placeholder `{policy}`, `{inventory}`, `{compiled}`, dan `{acl}`
serta `{checker}` bila diperlukan. Runner memakai komentar drop dari laporan
compiler atau nilai `--default-drop-comment` jika diatur.

Benchmark menjalankan kedua metode secara default. Gunakan `--method manual`
untuk membatasi pengukuran ke ACL acuan, atau `--method auto` untuk alur renderer.
Satu metode menjadwalkan enam juta paket di luar smoke test. Buka `run.json`
di bawah `results/experiments/` untuk melihat status per percobaan, lokasi
bukti, dan rangkuman. Untuk mengoperasikan verifier pada lab yang sudah aktif,
lihat [panduan verifier](docs/verifier.md).

## Contoh kebijakan

| VLAN sumber | VLAN tujuan | Layanan yang diizinkan |
| --- | --- | --- |
| Staff (10) | Servers (40) | HTTPS |
| Guest (20) | Servers (40) | DNS melalui UDP dan TCP |
| IoT (30) | Servers (40) | MQTT |

Akses antar-VLAN lainnya menggunakan kebijakan default `deny`.
Semantik aturan dan batas cakupan dijelaskan di [arsitektur](docs/architecture.md).
