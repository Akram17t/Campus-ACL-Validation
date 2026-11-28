# Skenario eksperimen

[Skenario YAML](scenarios.yaml) mencatat percobaan dari host Containerlab melalui
interface data `eth1`. Setiap ID kasus sama dengan ID probe layanan pada
[baseline](../topology/baseline.yaml). Baseline dijalankan saat seluruh layanan
terjangkau dan tabel ACL belum terpasang, termasuk untuk kasus yang akan diblokir.

| Sumber (IP, VLAN) | Tujuan (IP, VLAN) | Layanan | Ekspektasi | Aturan |
| --- | --- | --- | --- | --- |
| Staff (10.10.10.10, 10) | Servers (10.10.40.10, 40) | HTTPS TCP/443 | allow | `staff-https` |
| Guest (10.10.20.10, 20) | Servers (10.10.40.10, 40) | DNS UDP/53 | allow | `guest-dns` |
| Guest (10.10.20.10, 20) | Servers (10.10.40.10, 40) | DNS TCP/53 | allow | `guest-dns` |
| IoT (10.10.30.10, 30) | Servers (10.10.40.10, 40) | MQTT TCP/1883 | allow | `iot-mqtt` |
| Guest (10.10.20.10, 20) | Servers (10.10.40.10, 40) | HTTPS TCP/443 | deny | Default deny |
| Servers (10.10.40.10, 40) | Staff (10.10.10.10, 10) | HTTPS TCP/443, inisiasi baru | deny | Default deny |
| Staff (10.10.10.10, 10) | Servers (10.10.40.10, 40) | Echo UDP/443 | deny | Default deny |

Respons valid pada kasus allow juga menguji trafik balasan. Kasus inisiasi balik
menguji koneksi baru. Kasus UDP/443 menggunakan layanan echo sungguhan untuk
menguji batas izin HTTPS TCP/443. Bersihkan conntrack sebelum menguji konfigurasi
baru dan jalankan kasus satu per satu pada lab yang terisolasi.

Laporan lokal `results/verification.json` mengikuti
[kontrak verifier](../docs/architecture.md#verifier--resultsverificationjson).
Catat hasil aktual, status, kesiapan baseline, durasi, dan bukti tiap kasus.
Untuk deny, cocokkan probe yang terkirim dengan kenaikan counter drop pada
tabel ACL. Timeout tanpa bukti yang cukup menghasilkan `unknown` dan `error`.

Jalankan pemeriksaan konsistensi skenario:

```bash
python -B -m unittest discover -s tests -p 'test_scenarios.py'
```
