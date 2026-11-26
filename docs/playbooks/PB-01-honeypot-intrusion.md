# Playbook PB-01: High-Confidence Deception Sensor Intrusion (`soc-honeypot`)

- **Klasifikasi Keparahan:** Kritis / High-Confidence (`Wazuh Level 12`)
- **Aturan Pemicu:** `Rule ID 100100–100110` (`sensor == soc-honeypot`)
- **Port Umpan (`10.10.10.1`):** `2121/tcp` (FTP), `2222/tcp` (SSH), `2323/tcp` (Telnet), `8080/tcp` (HTTP Admin)
- **Pemetaan MITRE ATT&CK:** `T1046` (Network Service Discovery), `T1595` (Active Scanning), `T1021` (Remote Services), `T1110` (Brute Force)

---

## 1. Indikator & Deteksi
Karena alamat `10.10.10.1` pada port `2121`, `2222`, `2323`, dan `8080` tidak melayani trafik produksi apa pun, **setiap koneksi TCP ke port tersebut merupakan aktivitas pemindaian atau pergerakan lateral dengan tingkat *false-positive* mendekati nol**.

## 2. Verifikasi Otomasi (*Containment Check* < 1 Menit)
Pastikan `soc-engine` telah memblokir `src_ip` penyerang secara otomatis:

```bash
# Cek status blokir aktif di kernel nftables
sudo socctl bans

# Cek riwayat keputusan & eskalasi tier pada audit log
socctl audit --ip <SRC_IP>
```

- Jika `src_ip` merupakan pelanggaran berulang (*offense #2+*), pastikan durasi blokir telah naik ke `6h` atau `24h` (`Rule ID 100142`).

## 3. Investigasi Forensik (*Triage & Scoping*)
1. **Periksa payload awal yang dikirim penyerang ke Honeypot:**
   ```bash
   grep '"src_ip":"<SRC_IP>"' /var/log/soc-honeypot/honeypot.json | tail -n 20
   ```
2. **Periksa apakah penyerang juga mengirim paket eksploitasi ke VM target di `soc-lan` sebelum terblokir:**
   ```bash
   sudo grep '"src_ip":"<SRC_IP>"' /var/log/suricata/eve.json | tail -n 20
   ```
3. Identifikasi apakah `src_ip` berasal dari host internal `10.10.10.0/24` yang telah dikompromikan (*lateral movement*).

## 4. Eradikasi & Pemulihan
- Jika `src_ip` memerlukan masa isolasi lebih panjang selama investigasi berlangsung:
  ```bash
  sudo socctl unban <SRC_IP>
  sudo socctl ban <SRC_IP> --timeout 24h --reason "PB-01 Lateral Movement Investigation"
  ```
- Isolasi host sumber di segmen `soc-lan` dan periksa proses mencurigakan, *cronjob*, atau *reverse shell* aktif pada host tersebut.

## 5. Dokumentasi Pasca-Insiden
Hasilkan laporan forensik harian untuk arsip insiden:
```bash
make report
```

