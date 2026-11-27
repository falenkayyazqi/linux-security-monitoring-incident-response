# Incident Timeline — SSH Brute-Force Detection and Response

**Bahasa:** Indonesia | [English Version](incident-timeline.md)

## Ringkasan Insiden

Simulasi terkontrol dilakukan dengan mengirimkan percobaan autentikasi SSH berulang dari Kali Linux ke Ubuntu dalam lab VMware host-only. Aktivitas ini berasal dari jaringan lab, bukan dari internet publik.

## Environment

- Simulation source: Kali Linux — `192.168.82.130`
- Target endpoint: Ubuntu (`Falen-Vmware`) — `192.168.82.129`
- Monitoring platform: Wazuh self-hosted — `192.168.82.131`
- Agent: `ubuntu-falen` (ID `001`)
- Target username: `user`
- Monitored service: SSH
- Timestamp Ubuntu/Wazuh: WIB (`+07:00`)

## Timeline

| Waktu (WIB, 11 Oktober 2026) | Kejadian | Evidence |
|---|---|---|
| `13:41:06–13:41:08` | `/var/log/auth.log` di Ubuntu mencatat delapan baris `Failed password` dari `192.168.82.130` untuk username `user`. | `source-ip-investigation.log`, `05-ubuntu-auth-log-failed-passwords.png` |
| `13:41:07.779` | Wazuh Threat Hunting menampilkan alert rule `5763`, level `10`, untuk pola SSH brute-force. Detail event mencantumkan agent `ubuntu-falen`, source IP `192.168.82.130`, username `user`, dan MITRE ATT&CK `T1110`. `full_log` pada alert merujuk ke percobaan gagal keempat (`13:41:06.530677`). | `06-wazuh-bruteforce-alert.png`, `07-wazuh-alert-details.jpg` |
| `13:41:07` | Active Response mulai menjalankan `firewall-drop`. Pemeriksaan firewall Ubuntu menunjukkan aturan `DROP` untuk source IP `192.168.82.130`. | `08-active-response-firewall-drop.png` |
| `13:43:04–13:43:07` | SSH log mencatat koneksi dari source yang sama dengan status `Timeout before authentication`. | `source-ip-investigation.log` |
| `13:44:08` | Active Response mencatat perintah `delete` untuk `firewall-drop`, sekitar 181 detik setelah block dipasang. Timeout yang dikonfigurasi adalah 180 detik. | `active-responses-excerpt.log` |
| Pemeriksaan endpoint akhir | Tidak ada active block. SSH dan Wazuh Agent tetap aktif. Screenshot Kali secara terpisah menunjukkan TCP/22 berstatus `open`. | `response-verification.txt`, output `nc` pada `04-hydra-no-valid-password.png` |
| Setelah simulasi | Verifikasi mencatat `PasswordAuthentication no`, `MaxAuthTries 3`, SSH aktif, Wazuh Agent aktif, dan tidak ada active block untuk source IP tersebut. | `response-verification.txt` |

**Catatan timestamp:** Timeline menggunakan timestamp Ubuntu dan Wazuh (WIB, UTC+7). VM Kali menggunakan `America/New_York` (UTC-4), 11 jam di belakang WIB. Karena itu, waktu Hydra (`02:40:52–02:42:34` di Kali) setara dengan `13:40:52–13:42:34 WIB`. Screenshot tidak menampilkan waktu saat `nc` dijalankan. Satu-satunya koneksi lanjutan dari source tersebut di `auth.log` tercatat pada `13:44:26`, setelah block dicabut. Waktu ini konsisten dengan pemeriksaan `nc`, tetapi screenshot tidak membuktikan bahwa keduanya merupakan koneksi yang sama.

## Temuan Investigasi

- Source IP `192.168.82.130` merupakan Kali VM di lab ini.
- Target pengujian adalah layanan SSH pada Ubuntu `192.168.82.129`, dengan username `user` dan password yang salah.
- Hydra menampilkan `0 valid password found`.
- Log memuat delapan baris `Failed password` yang terkait dengan deteksi rule `5763`. Alert muncul pada percobaan keempat karena konfigurasi agent mengumpulkan `/var/log/auth.log` dan `journald` sekaligus. Akibatnya, setiap event terhitung dua kali terhadap frequency rule sebesar 8. Penjelasan lengkap tersedia pada Section 3 laporan insiden.
- Tidak ditemukan event `Accepted password` atau `Accepted publickey` dari source tersebut pada potongan log yang diperiksa.
- Verifikasi akhir tidak menemukan active source-IP block; SSH dan Wazuh Agent tetap aktif.
- Artefak yang diperiksa tidak menunjukkan bukti privilege escalation terkait simulasi. Kesimpulan ini terbatas pada evidence dan rentang waktu yang tersedia.

## Percobaan Awal dan Pemulihan Konfigurasi

Percobaan awal sebelum simulasi utama hanya menghasilkan satu baris `Failed password` pada `attempt1-throttled-auth.log` dan tidak memicu rule `5763`. Catatan lab menunjukkan bahwa kontrol OpenSSH (`MaxAuthTries` dan `PerSourcePenalties`) membatasi jumlah kegagalan pada percobaan tersebut.

Kedua kontrol dilonggarkan sementara untuk simulasi deteksi terkontrol, lalu dikembalikan ke konfigurasi hardening. Verifikasi akhir mencatat:

```text
SSH: active
WAZUH AGENT: active
PasswordAuthentication no
maxauthtries 3
ACTIVE RESPONSE BLOCK: No active block
```

Nilai `PerSourcePenalties` pada file verifikasi juga menunjukkan bahwa parameter tersebut telah dikembalikan ke konfigurasi hardening yang digunakan.

## Alur Respons

**SSH failures → Wazuh rule 5763 → Active Response `firewall-drop` → temporary source-IP block → timeout and recovery verification → restore hardened SSH configuration.**
