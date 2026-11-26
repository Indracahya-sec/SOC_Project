# Playbook PB-03: False-Positive Unban & Emergency Firewall Recovery

- **Klasifikasi Operasional:** Pemulihan Layanan / *Security Operations Maintenance*
- **Aturan Audit Terkait:** `Rule ID 100130` (Emergency Set Flush), `Rule ID 100143` (Whitelist Protection), `Rule ID 100144` (Manual `socctl` Action)
- **Pemetaan MITRE ATT&CK:** `T1562.004` (Disable or Modify System Firewall — Audited Admin Action)

---

## 1. Jaminan Dasar (*Immutable Whitelist*)
Secara desain, subnet manajemen **`192.168.56.0/24` (`enp0s8`)**, **`127.0.0.1/32`**, dan **`10.10.10.1/32`** dilindungi di **dua lapisan independen**:
1. Di kernel `nftables` (`ip saddr @whitelist_ips accept` dievaluasi **sebelum** `@blocked_ips`).
2. Di kode Python `engine/blocker.py` (`NftablesBlocker.validate_candidate_ip`), yang menolak pemblokiran meskipun dipanggil secara manual melalui `socctl ban`.

Dengan demikian, sesi administrasi SSH dan konsol manajemen SOC dari `192.168.56.0/24` tidak akan pernah terputus oleh mekanisme *Active Defense*.

---

## 2. Prosedur A — Unban Satu Alamat IP (*Targeted False-Positive Recovery*)
Gunakan prosedur ini apabila satu host sah di `soc-lan` (misalnya saat pengujian resmi) tidak sengaja terblokir:

```bash
# 1. Periksa alasan mengapa IP tersebut diblokir
socctl audit --ip <IP_TARGET>
sudo socctl bans

# 2. Hapus hanya IP terkait dari set blocked_ips (tercatat otomatis ke audit log & Wazuh Rule 100144)
sudo socctl unban <IP_TARGET> --reason "Authorized lab testing host"

# 3. Pastikan IP sudah tidak ada di daftar blokir
sudo socctl bans
```

---

## 3. Prosedur B — *Emergency Full Unblock* (Flush Seluruh Set Dinamis)
Gunakan prosedur ini hanya dalam kondisi darurat apabila banyak host terblokir secara bersamaan:

```bash
sudo bash /home/indra/SOC-Server/scripts/emergency_unblock.sh
```

Efek perintah di atas:
- Menjalankan `sudo nft flush set inet soc_filter blocked_ips` tanpa menghapus aturan firewall statis ataupun NFQUEUE Suricata.
- Mengirim jejak audit ke syslog (`tag: soc-emergency`), yang otomatis didekode oleh `local_decoder.xml` dan dicatat oleh Wazuh **`Rule ID 100130`**.

---

## 4. Verifikasi Kesehatan Pasca-Pemulihan
Pastikan seluruh komponen SOC tetap beroperasi normal setelah tindakan pemulihan:

```bash
make health
```

