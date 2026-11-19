# Campus ACL Validation

Proyek tugas besar Software Defined Networking (SDN) untuk mengotomatisasi
pembuatan dan validasi aturan akses jaringan kampus berbasis VLAN.

Sistem yang dituju menerima kebijakan akses, menerjemahkannya menjadi ACL,
mendeteksi aturan yang bertentangan atau tertutupi, lalu menguji apakah perilaku
jaringan sesuai dengan kebijakan tersebut.

## Status

Pembacaan dan validasi kebijakan YAML sudah tersedia di `src/compiler.py`,
beserta contoh konfigurasi dan topologi dasar. Checker konflik, shadowing, dan
redundansi tersedia di `src/checker.py`. Layanan uji dan pemeriksaan baseline ada
di `topology/`, sedangkan deployer ada di `src/deployer.py`. Rendering ACL router
dan verifier Scapy belum diimplementasikan, sehingga kebijakan belum dapat
diterapkan end-to-end. Deployer dan baseline belum pernah dijalankan pada lab nyata.

## Struktur repositori

```text
.
├── README.md
├── requirements.txt
├── .gitignore
├── topology/               # Topologi Containerlab dan konfigurasi router
│   ├── README.md
│   ├── Dockerfile          # Image Linux dengan tool routing dan nftables
│   ├── Dockerfile.host     # Image host uji dengan python3 dan openssl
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
│   └── verifier.py         # Pengujian paket dengan Scapy
├── tests/                  # Pengujian compiler dan checker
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

```powershell
python -B -m src.checker
```

Perintah di atas memvalidasi `policies/campus.yaml` dan `topology/vlans.yaml`, lalu
menulis `results/checker.json`. Status `blocked` muncul jika ada konflik tindakan.
Shadowing dan redundansi hanya berupa warning. Detail aturan analisis dan opsi
path ada di [arsitektur](docs/architecture.md#checker--resultscheckerjson).

## Baseline dan deployment

Dijalankan pada host Linux dengan lab aktif. Panduan lengkap ada di
[topologi](topology/README.md) dan [arsitektur](docs/architecture.md).

```bash
docker build -t campus-acl-router:1.0 -f topology/Dockerfile topology
docker build -t campus-acl-host:1.0 -f topology/Dockerfile.host topology
sudo containerlab deploy -t topology/campus.clab.yml
python3 topology/baseline.py
python3 -B -m src.deployer
python3 -B -m src.deployer --restore-baseline
```

Baris `src.deployer` pertama memasang ACL dan memerlukan `results/compiled-acl.json`
dari compiler. Baris kedua mengembalikan router ke kondisi tanpa ACL.

## Contoh kebijakan

| VLAN sumber | VLAN tujuan | Layanan yang diizinkan |
| --- | --- | --- |
| Staff (10) | Servers (40) | HTTPS |
| Guest (20) | Servers (40) | DNS melalui UDP dan TCP |
| IoT (30) | Servers (40) | MQTT |

Akses antar-VLAN lainnya menggunakan kebijakan default `deny`.
Semantik aturan dan batas cakupan dijelaskan di [arsitektur](docs/architecture.md).

## Tahapan implementasi

1. Pembacaan dan validasi YAML sudah tersedia; berikutnya lengkapi compiler ACL.
2. Checker konflik, shadowing, dan redundansi sudah tersedia.
3. Topologi Containerlab, layanan uji, baseline, dan deployer sudah tersedia.
4. Buat verifier Scapy dan skenario eksperimen akses yang diizinkan/ditolak.
5. Simpan hasil pengukuran di `results/` dan dokumentasikan evaluasinya.
