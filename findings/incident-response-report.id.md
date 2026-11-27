# Incident Investigation & Response Report
## SSH Brute-Force Detection and Automated Response with Wazuh

**Bahasa:** Indonesia | [English Version](incident-response-report.md)

## 1. Executive Summary

Simulasi SSH brute-force terkontrol dilakukan di lab VMware. Kali Linux (`192.168.82.130`) mengirimkan percobaan autentikasi berulang ke layanan SSH pada Ubuntu (`192.168.82.129`) menggunakan username `user` dan password yang salah. Aktivitas pada Ubuntu dipantau oleh Wazuh Agent `ubuntu-falen`, yang terhubung ke Wazuh Server (`192.168.82.131`).

Wazuh menghasilkan alert rule `5763` level 10 dan menjalankan Active Response `firewall-drop`. Pemeriksaan firewall Ubuntu menunjukkan aturan `DROP` untuk source IP tersebut. Log Active Response kemudian mencatat perintah `delete` setelah timeout 180 detik. Verifikasi akhir menunjukkan tidak ada active block, sementara layanan SSH dan Wazuh Agent tetap aktif. Konfigurasi hardening SSH juga telah dipulihkan, termasuk `PasswordAuthentication no` dan `MaxAuthTries 3`.

Hydra melaporkan `0 valid password found`. Tidak ditemukan event login berhasil atau bukti privilege escalation yang terkait dalam artefak yang diperiksa. Kesimpulan ini hanya berlaku untuk evidence dan rentang waktu yang tersedia.

## 2. Lab Architecture and Agent Status

```text
Kali Linux — 192.168.82.130
        |
        | Controlled SSH authentication simulation
        v
Ubuntu endpoint — 192.168.82.129
        |
        | Wazuh Agent: ubuntu-falen (ID 001)
        v
Wazuh Server — 192.168.82.131
  ├── Wazuh Manager
  ├── Wazuh Indexer
  └── Wazuh Dashboard
```

Seluruh alamat IP tersebut bersifat privat dan digunakan di dalam lab. Kali menjadi simulation source, Ubuntu merupakan monitored endpoint sekaligus lokasi penerapan firewall response, sedangkan Wazuh Server menangani monitoring dan analisis event secara terpusat.

### Dashboard awal

![Wazuh Dashboard sebelum agent diregistrasikan](../evidence/screenshots/00-wazuh-dashboard-before-agent.png)

*Evidence: Dashboard Wazuh pada alamat lab `192.168.82.131` sebelum agent diregistrasikan.*

### Registrasi dan status agent

![Output terminal yang menunjukkan agent ubuntu-falen berstatus Active](../evidence/screenshots/01-wazuh-agent-active-terminal.png)

*Evidence: Output terminal Wazuh yang menunjukkan `ubuntu-falen` berstatus Active.*

![Wazuh Dashboard yang menampilkan agent ID 001 dan endpoint 192.168.82.129](../evidence/screenshots/02-wazuh-agent-active-dashboard.png)

*Evidence: Wazuh Dashboard menampilkan agent `ubuntu-falen`, ID `001`, endpoint `192.168.82.129`, dengan status Active.*

## 3. Detection

Wazuh Agent mengirimkan authentication telemetry dari Ubuntu ke Wazuh. Alert dan definisi rule pada ruleset yang terpasang menunjukkan parameter berikut:

| Parameter | Nilai |
|---|---|
| Rule ID | `5763` |
| Rule description | `sshd: brute force trying to get access to the system. Authentication failed.` |
| Rule level | `10` |
| Rule frequency / timeframe | `8` events / `120` seconds |
| Source IP | `192.168.82.130` |
| Target endpoint | `192.168.82.129` |
| Target username | `user` |
| Service | SSH |
| MITRE ATT&CK | `T1110 — Brute Force` |
| Agent | `ubuntu-falen` (`001`) |

Log investigasi memuat delapan baris `Failed password` dari source IP tersebut pada rentang sekitar `13:41:06–13:41:08 WIB`. Wazuh Threat Hunting menampilkan alert rule `5763` pada 11 Oktober 2026 pukul `13:41:07.779 WIB`.

### Definisi rule pada ruleset

![Definisi rule 5763 pada ruleset Wazuh](../evidence/screenshots/03-wazuh-rule-5763-ruleset.png)

*Evidence: Definisi rule `5763` pada ruleset yang terpasang, termasuk frequency dan timeframe.*

### Raw authentication events pada Ubuntu

![Failed SSH password attempts pada auth.log](../evidence/screenshots/05-ubuntu-auth-log-failed-passwords.png)

*Evidence: Baris `auth.log` yang mencatat failed SSH password attempts dari `192.168.82.130`.*

### Alert di Threat Hunting

![Alert brute-force rule 5763 di Threat Hunting](../evidence/screenshots/06-wazuh-bruteforce-alert.png)

*Evidence: Threat Hunting menampilkan alert rule `5763`, level `10`, pada agent `ubuntu-falen`.*

### Detail alert

![Detail alert Wazuh](../evidence/screenshots/07-wazuh-alert-details.jpg)

*Evidence: Detail alert yang memuat source IP, target username, rule frequency, dan MITRE ATT&CK `T1110`.*

**Mengapa alert muncul pada percobaan keempat?**

Walaupun frequency rule ditetapkan sebesar 8 event, alert muncul pada percobaan gagal keempat. `full_log` pada alert merujuk ke event `13:41:06.530677` dengan source port `57296`.

Penyebabnya terlihat pada `previous_output` dan `full_log` di `active-responses-excerpt.log`: empat percobaan pertama muncul dua kali, yaitu dalam format journald (`Oct 11 06:41:06 ...`) dan format `auth.log` (`2026-10-11T13:41:06...+07:00`). Konfigurasi agent mengumpulkan kedua sumber tersebut, sehingga event yang sama dihitung dua kali oleh Wazuh.

Potongan konfigurasi yang diperiksa menunjukkan:

```text
190:    <location>/var/log/auth.log</location>
198:    <location>journald</location>
223:    <location>/var/log/auth.log</location>
```

Pengumpulan ganda ini belum diperbaiki sebelum simulasi, sehingga hasil di atas merepresentasikan konfigurasi lab saat pengujian dilakukan.

## 4. Investigation

Investigasi mencocokkan alert Wazuh dengan authentication logs, output Hydra, firewall state, dan hasil verifikasi endpoint. Artefak yang digunakan meliputi:

- Wazuh Dashboard / Threat Hunting untuk memeriksa rule ID, level, username, source IP, timestamp, dan MITRE ATT&CK metadata.
- `/var/log/auth.log` dan `source-ip-investigation.log` untuk menelusuri failed authentication dan koneksi sebelum autentikasi.
- Output Hydra untuk memeriksa hasil simulasi password testing.
- `active-responses-excerpt.log` dan screenshot terminal untuk meninjau pemanggilan `firewall-drop`.
- Output `iptables -S` untuk memeriksa firewall rules.
- `response-verification.txt` untuk memeriksa status SSH, Wazuh Agent, konfigurasi hardening, dan active block.

### Output simulasi Hydra

![Output Hydra dan pemeriksaan nc pada terminal Kali](../evidence/screenshots/04-hydra-no-valid-password.png)

*Evidence: Hydra melaporkan `0 valid password found`. Screenshot yang sama juga memuat output pemeriksaan `nc`.*

Source IP yang teridentifikasi adalah `192.168.82.130`, yaitu Kali Linux di lab ini. Username yang diuji adalah `user`, berbeda dari username `test` pada simulasi Phase 1.

Tidak ditemukan event `Accepted password` atau `Accepted publickey` dari source tersebut pada potongan log yang diperiksa. Artefak yang tersedia juga tidak menunjukkan privilege escalation terkait simulasi. Penilaian ini terbatas pada evidence yang ditinjau dan bukan pembuktian menyeluruh atas seluruh kemungkinan dampak.

## 5. Impact Assessment

- **Authentication outcome:** Hydra melaporkan `0 valid password found`. Potongan authentication log yang diperiksa hanya menunjukkan kegagalan autentikasi.
- **Privilege escalation:** Tidak ditemukan bukti privilege escalation yang berkaitan dengan source IP tersebut dalam artefak yang ditinjau.
- **Service availability:** SSH dan Wazuh Agent berstatus `active` pada verifikasi akhir. Screenshot Kali juga menunjukkan TCP/22 berstatus `open`, tetapi waktu pengambilan screenshot tidak tercatat.
- **Scope:** Pengujian merupakan simulasi di lab terkontrol. Evidence yang tersedia tidak menunjukkan dampak pada sistem produksi.

## 6. Containment

Setelah rule terpicu, Wazuh Active Response menjalankan `firewall-drop`. Screenshot terminal Ubuntu menunjukkan log `active-response/bin/firewall-drop: Starting` dan aturan `iptables` yang melakukan `DROP` terhadap trafik dari `192.168.82.130`.

![Active Response dan aturan firewall DROP](../evidence/screenshots/08-active-response-firewall-drop.png)

*Evidence: Log Active Response dan aturan `iptables DROP` untuk source IP `192.168.82.130`.*

Bukti tersebut menunjukkan bahwa temporary source-IP block diterapkan pada endpoint. Respons ini membatasi koneksi dari source yang teridentifikasi selama periode tertentu. Mekanisme tersebut bukan pengganti SSH hardening atau pengamanan kredensial.

## 7. Recovery

Active Response dikonfigurasi dengan timeout `180` detik. Evidence pemulihan yang tersedia menunjukkan:

- `response-verification.txt` mencatat `No active block` untuk source IP.
- `active-responses-excerpt.log` mencatat perintah `delete` untuk `firewall-drop` pada `13:44:08 WIB`, sekitar 181 detik setelah block mulai diterapkan pada `13:41:07 WIB`.
- Verifikasi endpoint mencatat SSH dan Wazuh Agent berstatus `active`.
- Konfigurasi SSH telah dikembalikan ke `PasswordAuthentication no` dan `MaxAuthTries 3`. Nilai `PerSourcePenalties` juga tercatat pada file verifikasi.

Screenshot Kali menunjukkan TCP/22 berstatus `open`. Pesan `inverse host lookup failed: Host name lookup failure` berkaitan dengan reverse-DNS lookup, sedangkan output berikutnya menunjukkan status TCP/22 `open`. Namun, screenshot tidak menampilkan waktu saat `nc` dijalankan sehingga tidak dapat digunakan untuk menetapkan waktu pasti setelah block berakhir.

Kali menggunakan timezone `America/New_York` (UTC-4), sedangkan Ubuntu dan Wazuh menggunakan WIB (UTC+7), dengan selisih 11 jam. Waktu Hydra (`02:40:52–02:42:34` pada Kali) setara dengan `13:40:52–13:42:34 WIB`. Rentang tersebut berada di antara marker `incident-start.txt` (`13:40:33 WIB`) dan `incident-end.txt` (`13:43:01 WIB`). Koneksi lanjutan dari source yang sama tercatat di `auth.log` pada `13:44:26 WIB`, setelah perintah `delete`. Hal ini konsisten dengan pemeriksaan `nc`, tetapi tidak membuktikan bahwa keduanya merupakan koneksi yang sama.

## 8. Limitations

- Lab menggunakan satu Ubuntu endpoint sebagai monitored host dan satu Kali VM sebagai simulation source.
- Skenario ini belum mencakup enterprise-scale multi-endpoint correlation, identity provider integration, centralized ticketing, atau platform SOAR terpisah.
- Kali menggunakan timezone UTC-4, sedangkan Ubuntu dan Wazuh menggunakan WIB (UTC+7). Karena itu, timestamp Ubuntu dan Wazuh menjadi acuan utama untuk timeline.
- Rule terpicu pada empat percobaan gagal yang berbeda, bukan delapan, karena event dikumpulkan dari dua log source. Konfigurasi `localfile` belum diubah dan simulasi tidak diulang.
- Kesimpulan dibatasi pada log dan screenshot yang tersedia. Tidak ditemukannya bukti pada artefak terbatas bukan berarti seluruh kemungkinan dampak telah terbantahkan.

## 9. Lessons Learned

Lab ini memperlihatkan alur kerja:

**Detection → Triage → Investigation → Containment → Verification → Recovery → Reporting**

Phase 1 menggunakan Python untuk mengorelasikan failed authentication dari log lokal dan menghasilkan JSON alert. Phase 2 menambahkan centralized event collection, rule-based detection melalui Wazuh, dan temporary firewall containment.

Pengujian juga menunjukkan bahwa SSH hardening dan monitoring saling melengkapi. Hardening membatasi peluang percobaan autentikasi, sedangkan SIEM membantu mengenali pola yang memenuhi detection rule dan memulai respons yang dapat diverifikasi.

Satu hal penting dari investigasi ini adalah perlunya mencocokkan alert dengan raw logs. Perbandingan `full_log` dan `previous_output` dengan `auth.log` menunjukkan bahwa satu event dikumpulkan melalui dua sumber log, sehingga memengaruhi perhitungan frequency rule.
