# Laporan eksperimen Campus ACL

## Metode

Smoke test memakai [tujuh skenario](../experiments/scenarios.yaml) pada empat
VLAN. Runner mengambil baseline routing dan layanan dari lab baru, memasang
ACL, membersihkan conntrack, lalu menjalankan verifier dari host sumber. Pada
kasus TCP, verifier mencocokkan SYN-ACK dan mengonfirmasi layanan aplikasi.
Kasus UDP memerlukan respons DNS atau echo yang cocok. Bukti deny berasal dari
satu kenaikan counter drop yang cocok dengan paket tanpa balasan pada lab yang
terisolasi. Setelah tiap percobaan, runner mengembalikan router ke baseline.

Benchmark mengikuti *Network Automation Research*, Topik 21, slide 51–52.
Benchmark menjalankan 25 kebijakan dengan 5, 10, 25, 50, dan 100 aturan
(lima varian per ukuran). Setiap metode menjalankan 10 pengulangan per kebijakan
dan mengirim 1.000 paket pada tiap kasus. Ada 24 kasus TCP SYN dan UDP DNS pada
12 pasangan VLAN berarah, dengan DNS lab pada port 1053. Port tambahan pada
korpus memperbesar ukuran kebijakan dan berada di luar sampel paket tersebut.
Konfigurasi dan payload pengujian hanya memakai alamat serta layanan lab.

Jalur otomatis menggunakan validator, checker, renderer, dan deployer proyek.
Jalur pembanding menerapkan berkas nftables acuan yang disusun terpisah dari
renderer. Latensi deployment mencakup validasi native, pemasangan, readback,
dan flush conntrack untuk masing-masing metode. Waktu menyusun berkas acuan
di luar pengukuran. Checker dan linter regex juga diukur secara offline.
Linter mencari pengulangan identik berdasarkan VLAN sumber, VLAN tujuan, dan
nama layanan. Label uji mencakup duplikat literal dan penggabungan aturan
layanan TCP/UDP yang sepenuhnya tertutupi.

Runner menyimpan median dan P95 per ukuran untuk durasi kompilasi, CPU dan peak
RSS renderer, deployment, serta verifikasi. False accept dihitung terhadap
jumlah paket yang dijadwalkan dengan ekspektasi deny. False reject memakai
jumlah yang dijadwalkan dengan ekspektasi allow. Hasil yang belum bisa
dipastikan dilaporkan dengan penyebut seluruh paket yang dijadwalkan pada
percobaan yang mencapai tahap verifikasi. Status per percobaan mencatat tahap
yang tertahan sebelum verifikasi.

## Hasil terverifikasi pada 28 November 2026

| Tahap | Hasil |
| --- | --- |
| Korpus offline | 25 kebijakan dan 250 pengulangan checker/linter. |
| Deteksi shadowing | Checker menemukan 450/450 label dan linter regex 200/450. Keduanya menghasilkan 0 positif palsu pada korpus ini. |
| Sintaks ACL acuan | Seluruh 26 berkas, termasuk satu ACL smoke test, diterima `nft -c` pada image router proyek. |
| Smoke test ACL acuan | Docker Desktop Linux ARM64 dan Containerlab 0.82.0. Baseline 30/30, verifier 7/7 (4 allow, 3 deny), pemulihan berhasil, dan teardown berhasil. |
| Pilot ACL acuan | Satu pengulangan kebijakan lima aturan `rules-005-v1`, dengan 24/24 kasus dan 24.000 paket. Baseline 54/54, false accept 0/21.000, false reject 0/3.000, hasil tidak pasti 0/24.000. |
| Smoke test compiler proyek | Artefak diterima `nft -c`. Baseline 30/30, deployment dan readback cocok, verifier 7/7 (4 allow, 3 deny), pemulihan dan teardown berhasil. |

Pilot mencatat sekitar 0,486 detik untuk deployment dan 105,041 detik untuk
verifikasi. Pilot juga menguji deny eksplisit dan default deny pada trafik
benchmark. Waktu tersebut berasal dari satu pengulangan pada satu ukuran.

Run awal menemukan subnet manajemen bawaan Containerlab bertumpang tindih
dengan jaringan Docker yang sudah ada. Runner kini memakai salinan topologi
per run dengan jaringan manajemen tersendiri dan alokasi subnet otomatis.
Konfigurasi link data dan alamat VLAN mengikuti topologi proyek.

## Benchmark penuh

<!-- full-benchmark:start -->
Run `20261128T111618Z-poa3pm07` dimulai pada 28 November 2026 pukul 18.16 WIB
di Docker Desktop Linux ARM64. Targetnya 250 pengulangan dan enam juta paket
untuk masing-masing metode. Bukti mentah disimpan di `results/experiments/`.
Status akhir run ini belum dapat dikonfirmasi dari checkout saat ini karena
bukti mentahnya tidak tersedia lokal. Snapshot terakhir yang terdokumentasi mencatat 13 dari 500
pengulangan lulus. Seluruh 312.000 paket pada snapshot tersebut terkirim
dengan nol false accept, false reject, dan hasil tidak pasti.
<!-- full-benchmark:end -->

## Pengujian ulang 2 Desember 2026

128 tes lokal lulus di Windows setelah dependensi proyek dipasang dan pembuatan
sertifikat lab dibuat independen dari konfigurasi OpenSSL host. Compiler
menghasilkan `ready` dan checker `pass`. Run offline
`20261202T133954Z-bzdvy2rm` menyelesaikan 25 kebijakan dan 250 pengukuran;
checker mendeteksi 450/450 label shadowing, regex 200/450, dan kedua metode
memiliki nol positif palsu pada korpus ini.

Image router, host, dan runner berhasil dibangun di mesin Windows setelah
pemulihan WSL dengan shutdown dan memulai ulang Docker Desktop. Run
`20261202T135322Z-r1tv5vze` dimulai pukul 20.53 WIB di Docker Desktop Linux x86_64.
Smoke test otomatis dan ACL acuan masing-masing lulus baseline 30/30 serta
verifier 7/7, dengan deployment/readback cocok dan pemulihan baseline berhasil.
Tidak ada false accept, false reject, atau paket unknown pada smoke test ini.
Benchmark penuh dihentikan atas permintaan pengguna setelah empat percobaan
lengkap: dua pengulangan otomatis dan dua pengulangan ACL acuan, semuanya pada
`rules-005-v1` (lima aturan). Masing-masing lulus 24/24 kasus dengan 24.000 paket.
Total 96.000 paket terkirim, false accept 0/84.000, false reject 0/12.000, dan
unknown 0/96.000. Rincian durasi tiap percobaan ada di dokumentasi bukti pengujian.
Hasil ini merupakan pilot pada satu ukuran, bukan benchmark penuh lintas ukuran.

Percobaan kelima terputus saat penghentian dan tidak dimasukkan ke metrik hasil
lengkap. Laporan mentah tetap berstatus `error` dengan alasan eksperimen
dihentikan sebelum selesai. Pemulihan baseline berhasil, teardown `pass`, dan
semua container lab sudah dibersihkan. Container runner berhenti dengan exit code 2.

Screenshot, log, snapshot hasil, dan langkah menjalankan ulang tersedia di
[bukti pengujian](validation.md). Hasil runtime November di atas merupakan
catatan dari mesin ARM64 dan tidak dihitung sebagai hasil pengujian ulang ini.
