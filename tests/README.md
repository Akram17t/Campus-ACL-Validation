# Pengujian

Jalankan dari root repo setelah menginstal `requirements.txt`:

```bash
python -B -m unittest discover -s tests -v
```

- `test_compiler.py`: input contoh, urutan aturan, YAML aman, key/ID duplikat,
  format dokumen, versi, VLAN/subnet/gateway, layanan/protokol/port, serta
  referensi dan tindakan aturan. Setiap kasus tidak valid memeriksa kode/lokasi error.
- `test_topology.py`: konsistensi link, VLAN access/trunk, IP/gateway, routing,
  dan ketiadaan pemasangan ACL saat startup.

- `test_checker.py`: penguraian layanan, aturan beririsan dan tidak beririsan,
  konflik, shadowing penuh vs sebagian, redundansi, layanan multi-protokol, nama
  layanan berbeda dengan match sama, serta exit code dan laporan CLI.

- `test_services.py`: protokol DNS/MQTT, layanan lab lewat loopback, dan probe
  yang gagal pada port tertutup atau tanpa balasan. Tes HTTPS dilewati jika
  `openssl` tidak ada.
- `test_baseline.py`: logika `topology/baseline.py` dengan runner palsu,
  kecocokan `baseline.yaml` dengan inventaris serta topologi, dan kecocokan probe
  dengan seluruh match pada kebijakan.
- `test_deployer.py`: prasyarat, pemasangan, readback, pemulihan, dan exit code
  `src/deployer.py` dengan router nft palsu, termasuk pembandingan isi match hasil
  readback. Artefak nft pada tes dihasilkan oleh `compile_policy` di `src/compiler.py`.

- `test_acl_renderer.py`: keluaran nftables, urutan match, default deny, dan
  penolakan artefak untuk input invalid atau kebijakan konflik.
- `test_verifier.py`: penilaian paket allow/deny/unknown dan kecukupan bukti counter.
- `test_scenarios.py`: konsistensi skenario dengan kebijakan dan baseline.
- `test_experiments.py`: korpus benchmark, ACL acuan, metrik, dan pemulihan lab.

Tes ini tidak menjalankan Containerlab atau membuktikan enforcement jaringan;
pengujian end-to-end dilanjutkan melalui `experiments/`. Bukti eksekusi terbaru
dan screenshot tersedia di [dokumentasi pengujian](../docs/validation.md).
