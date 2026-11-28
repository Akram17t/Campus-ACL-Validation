# Verifikasi paket pada Containerlab

Bangun ulang image host setelah `python3-scapy` ditambahkan ke Dockerfile.
Dari root repo pada host Linux dengan lab aktif, ambil baseline saat tabel
`ip campus_acl` belum terpasang. Pasang keluaran renderer nftables dan bersihkan
conntrack sebelum menjalankan verifier.

```bash
docker build -t campus-acl-host:1.0 -f topology/Dockerfile.host topology
# Jalankan topologi baru dengan image yang baru dibangun.
python -B topology/baseline.py --output results/baseline.json
python -B -m src.deployer --flush-conntrack
python -B -m src.verifier --baseline results/baseline.json
```

Gunakan laporan baseline dari lab dan sesi yang sama. Verifier mencocokkan ID dan
rincian cek layanan terhadap [matriks](../experiments/scenarios.yaml), lalu
mengirim paket Scapy dari host sumber pada `eth1`. Untuk TCP, SYN-ACK yang cocok
diikuti pemeriksaan layanan HTTPS, DNS TCP, atau MQTT dari IP sumber yang sama.
Untuk UDP, verifier mencocokkan jawaban DNS dengan ID dan alamat jawaban atau
memeriksa payload echo. IP dan gateway diambil dari konfigurasi host lab.

Rule drop perlu counter inline dan komentar yang sesuai dengan ID aturan. Drop
bawaan memakai `default-deny` atau nilai argumen `--default-drop-comment` jika
renderer memakai komentar lain. Satu proses verifier menjalankan satu kasus pada
satu waktu. Jaga agar lab bebas dari trafik uji lain selama pengukuran, terutama
karena counter default deny dipakai bersama oleh alur yang tidak cocok aturan.
Kenaikan tepat sejumlah paket tanpa respons pada satu counter yang relevan
memberi bukti deny. Counter berubah ambigu, timeout tanpa kenaikan, RST, serta
respons layanan yang salah dicatat sebagai hasil yang belum dapat dipastikan.

`results/verification.json` memuat ekspektasi, hasil aktual, status, durasi, bukti,
dan jumlah paket yang telah dikirim, diizinkan, ditolak, atau belum dapat
dipastikan. Jumlah `sent` yang diketahui dihitung dari pengiriman frame Scapy.
Pada kasus TCP, koneksi pemeriksaan layanan dicatat sebagai bukti tambahan dan
tidak masuk kuota SYN. Exit code `0` berarti semua kasus lulus, `1` berarti ada
akses terbukti menyimpang, dan `2` berarti prasyarat atau bukti belum cukup.
