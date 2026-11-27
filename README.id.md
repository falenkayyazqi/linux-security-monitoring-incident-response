# Linux Security Monitoring & Incident Response

Proyek portofolio cybersecurity berbasis lab yang mencakup monitoring autentikasi Linux, detection engineering dengan Python, pemantauan terpusat menggunakan Wazuh, investigasi insiden, temporary containment, dan recovery verification.

**Bahasa:** [English](README.md) | Bahasa Indonesia

## Gambaran Proyek

Proyek ini dibagi menjadi dua fase:

- **Phase 1 — Custom Log Detection:** skrip Python membaca `/var/log/auth.log` di Ubuntu, mengorelasikan failed SSH authentication berdasarkan source IP dan username dalam sliding time window, lalu mengekspor alert ke JSON.
- **Phase 2 — Wazuh SIEM / Active Response:** Wazuh self-hosted mengumpulkan authentication event dari Ubuntu, mendeteksi pola SSH brute-force, lalu menjalankan respons firewall sementara.

## Arsitektur Lab

```text
Kali Linux — simulation source
192.168.82.130
        |
        | Controlled SSH authentication attempts
        v
Ubuntu endpoint — Falen-Vmware
192.168.82.129
        |
        | Wazuh Agent: ubuntu-falen (ID 001)
        v
Wazuh Server — 192.168.82.131
  ├── Wazuh Manager
  ├── Wazuh Indexer
  └── Wazuh Dashboard
```

Seluruh alamat IP tersebut merupakan alamat privat di lab VMware terkontrol, bukan source IP dari serangan internet.

## Phase 1 — Python Authentication Log Monitor

### Konfigurasi deteksi

- Log source: `/var/log/auth.log`
- Threshold: 5 failed authentication attempts
- Sliding time window: 5 menit
- Correlation key: source IP + username
- Rentang analisis ditentukan melalui `--since` dan `--until`
- Output: ringkasan di terminal dan alert dalam format JSON

### Cara menjalankan

Skrip membutuhkan Python 3.7 atau lebih baru dan hanya menggunakan standard library. Untuk mereproduksi hasil berdasarkan evidence yang tersimpan, jalankan:

```bash
python3 log_monitor.py \
  --log evidence/ssh-auth-log.txt \
  --since 2026-09-25T17:59:00+07:00 \
  --until 2026-09-25T18:04:30+07:00 \
  --threshold 5 --window 5 \
  --output alerts.json
```

Untuk membaca log langsung di Ubuntu, arahkan `--log` ke `/var/log/auth.log`. Akses file tersebut membutuhkan root atau keanggotaan grup `adm`. Opsi `--since` dan `--until` menerima timestamp ISO 8601. Timestamp tanpa UTC offset akan dianggap menggunakan waktu lokal.

### Hasil

Pada rentang `2026-09-25T17:59:00+07:00` hingga `2026-09-25T18:04:30+07:00`, detektor mencatat:

- 10 failed SSH authentication events
- 1 accepted SSH authentication event
- 0 sudo commands
- 1 brute-force alert untuk source IP `192.168.82.130` dan username `test`

Event autentikasi yang berhasil menggunakan public key untuk akun `user`. Karena itu, detektor tidak mengklasifikasikannya sebagai keberhasilan login menggunakan password.

Evidence tersedia di `evidence/monitor-output.txt`, `evidence/alerts.json`, dan `evidence/ssh-auth-log.txt`. Detail tujuan, konfigurasi, simulasi, hasil, dan batasan Phase 1 dijelaskan dalam [Detection Analysis](findings/detection-analysis.id.md).

## Phase 2 — Wazuh Detection and Response

Simulasi Phase 2 menguji username `user` menggunakan password yang salah. Pengujian ini berbeda dari Phase 1, yang menghasilkan alert untuk username `test`.

| Parameter | Hasil |
|---|---|
| Wazuh Agent | `ubuntu-falen` (ID `001`), Active |
| Source | Kali Linux — `192.168.82.130` |
| Target | Ubuntu SSH — `192.168.82.129` |
| Wazuh rule | `5763`, level `10` |
| Rule frequency | 8 events dalam 120 detik |
| MITRE ATT&CK | `T1110 — Brute Force` |
| Hydra result | `0 valid password found` |
| Active Response | `firewall-drop` |

### Agent aktif

![Wazuh Agent berstatus Active di dashboard](evidence/screenshots/02-wazuh-agent-active-dashboard.png)

### Alert brute-force

![Alert Wazuh rule 5763](evidence/screenshots/06-wazuh-bruteforce-alert.png)

### Active Response dan firewall block

![Aturan firewall DROP yang diterapkan oleh Active Response](evidence/screenshots/08-active-response-firewall-drop.png)

Laporan lengkap mengenai detection, investigation, impact assessment, containment, dan recovery tersedia di [Incident Investigation & Response Report](findings/incident-response-report.id.md). Urutan kejadian juga dirangkum dalam [Incident Timeline](findings/incident-timeline.id.md).

## Recovery Verification

File `evidence/phase2-wazuh/response-verification.txt` mencatat bahwa:

- SSH berstatus `active`.
- Wazuh Agent berstatus `active`.
- `PasswordAuthentication no`.
- `MaxAuthTries 3`.
- Tidak ada active firewall block untuk source IP `192.168.82.130`.

Screenshot dari Kali juga menunjukkan TCP/22 berstatus `open`. Pesan `inverse host lookup failed` yang muncul sebelumnya berkaitan dengan reverse-DNS lookup, bukan kegagalan koneksi TCP. Waktu pengambilan screenshot `nc` tidak terlihat, sehingga hasil tersebut tidak digunakan untuk menetapkan waktu pasti pemulihan koneksi.

Log Active Response mencatat perintah `delete` untuk `firewall-drop` pada `13:44:08 WIB`, sekitar 181 detik setelah block dimulai pada `13:41:07 WIB`. Kali menggunakan `America/New_York` (UTC-4), sedangkan Ubuntu dan Wazuh menggunakan WIB (UTC+7).

## Struktur Repository

```text
Linux Security Monitoring & Incident Response/
├── README.md
├── README.id.md
├── log_monitor.py
├── evidence/
│   ├── alerts.json
│   ├── monitor-output.txt
│   ├── ssh-auth-log.txt
│   ├── sudo-activity.txt
│   ├── sshd_config.before-simulation
│   ├── screenshots/
│   │   └── 00–08 — bukti visual Phase 2
│   └── phase2-wazuh/
│       ├── attempt1-start.txt
│       ├── attempt1-end.txt
│       ├── attempt1-throttled-auth.log
│       ├── incident-start.txt
│       ├── incident-end.txt
│       ├── ssh-incident-auth.log
│       ├── source-ip-investigation.log
│       ├── response-verification.txt
│       ├── active-responses-excerpt.log
│       ├── ossec.conf.before-log-source-fix
│       └── sshd_config.before-incident
└── findings/
    ├── detection-analysis.md
    ├── detection-analysis.id.md
    ├── incident-timeline.md
    ├── incident-timeline.id.md
    ├── incident-response-report.md
    └── incident-response-report.id.md
```

## Ruang Lingkup dan Batasan

Proyek ini merupakan demonstrasi lab dengan satu Ubuntu endpoint dan satu Kali Linux sebagai simulation source, bukan deployment SOC produksi. Lab ini belum mencakup integrasi identity perusahaan, sistem tiket terpusat, korelasi multi-endpoint, atau platform SOAR terpisah. Seluruh kesimpulan dibatasi pada log dan screenshot yang tersedia.

## Keterampilan yang Ditunjukkan

Linux authentication log analysis, Python scripting, threshold-based detection, JSON alert generation, Wazuh Agent/Manager operation, SIEM alert investigation, MITRE ATT&CK mapping, Active Response, firewall verification, incident timeline analysis, SSH hardening, dan technical reporting.
