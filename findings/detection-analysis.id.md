# SSH Authentication Monitoring & Brute-Force Detection

**Bahasa:** Indonesia | [English Version](detection-analysis.md)

## Tujuan

Membangun log monitor sederhana dengan Python untuk membaca `/var/log/auth.log` di Ubuntu dan mendeteksi pola brute-force pada layanan SSH.

Monitoring mencakup:

- Failed SSH authentication
- Successful SSH authentication
- Brute-force attempts berdasarkan jumlah kegagalan dalam sliding time window
- Sudo activity sebagai telemetry pendukung

## Konfigurasi Deteksi

- Log source: `/var/log/auth.log`
- Threshold: 5 failed authentication attempts
- Time window: 5 menit
- Correlation key: source IP + username
- Analysis period:
  - Mulai: `2026-09-25T17:59:00+07:00`
  - Selesai: `2026-09-25T18:04:30+07:00`

## Simulasi

Aktivitas autentikasi dibuat dari VM Kali Linux:

- Source IP: `192.168.82.130`
- Target Ubuntu Server: `192.168.82.129`

Simulasi menghasilkan failed SSH authentication attempts terhadap username `admin`, `root`, dan `test`.

Akun `test` menerima enam percobaan password yang gagal selama periode analisis. Lima kegagalan dalam sliding time window sudah cukup untuk mencapai threshold deteksi. Simulasi juga menghasilkan satu successful SSH authentication menggunakan public key untuk akun `user`.

## Hasil Deteksi

Untuk periode analisis yang ditentukan, detektor mencatat:

- Failed logins: 10
- Accepted logins: 1
- Sudo commands: 0
- Alerts raised: 1

Alert yang dihasilkan adalah **`BRUTE-FORCE ATTEMPT`**, dengan detail:

- Source IP: `192.168.82.130`
- Target username: `test`
- Detection time: `2026-09-25T18:01:56.577144+07:00`
- Failed attempts dalam 5 menit: `5`

## Analisis Autentikasi

Event autentikasi yang gagal berasal dari percobaan menggunakan password. Sementara itu, event autentikasi yang berhasil memiliki atribut berikut:

- Username: `user`
- Source IP: `192.168.82.130`
- Authentication method: `publickey`

Dengan demikian, detektor tidak mengklasifikasikan successful public-key login sebagai keberhasilan autentikasi menggunakan password.

## Evidence

Evidence tersimpan di folder `evidence/`:

- `ssh-auth-log.txt` — filtered SSH authentication events dari periode simulasi
- `monitor-output.txt` — output terminal dari Python detector
- `alerts.json` — hasil deteksi terstruktur
- `sudo-activity.txt` — sudo activity pada periode analisis yang sama

## Batasan

Ini merupakan latihan host-based monitoring sederhana, bukan pengganti SIEM atau IDS/IPS untuk lingkungan produksi. Detektor membaca log autentikasi lokal dan menerapkan threshold-based rule. Fitur berikut belum tersedia:

- Centralized log collection
- Persistent alerting
- Automated response
- IP reputation analysis
- Cross-host correlation
- Advanced behavioral detection

## Pertimbangan Keamanan

Password authentication pada SSH hanya diaktifkan sementara untuk simulasi di lab terkontrol. Setelah pengujian, konfigurasi SSH dipulihkan dan diverifikasi melalui `PasswordAuthentication no`. Status layanan SSH juga diperiksa dan tetap `active` setelah konfigurasi dipulihkan.

## Kesimpulan

Lab ini menunjukkan alur kerja dasar SOC:

1. Menghasilkan authentication activity yang terkontrol.
2. Mengumpulkan authentication logs.
3. Mem-parsing event SSH yang relevan.
4. Mengorelasikan kegagalan berdasarkan source IP dan username.
5. Menerapkan threshold-based detection.
6. Menghasilkan alert terstruktur.
7. Menyimpan evidence pendukung.
8. Memulihkan server ke konfigurasi yang telah diperkuat.
