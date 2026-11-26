# SOC_Project — Autonomous Active Defense & Deception Platform

Platform **Security Operations Center (SOC)** dan **Autonomous Active Defense** berbasis Linux yang mengotomatiskan siklus pertahanan berlapis secara *real-time* dengan *Mean Time to Respond (MTTR)* < 3 detik:

`Inspect ──▶ Detect ──▶ Deceive ──▶ Mitigate ──▶ Audit`

Sistem ini melindungi segmen jaringan internal (`soc-lan` / `10.10.10.0/24`) dengan memadukan **Suricata 7 Inline IPS (`NFQUEUE`)**, **Multi-Port Deception Honeypot (`asyncio`)**, **Wazuh SIEM (MITRE ATT&CK)**, serta **Active Defense Engine** berbasis Python 3.11+ (*zero third-party dependencies*) yang mengeksekusi pemblokiran bertingkat otomatis di level kernel (`nftables`), dilengkapi proteksi *anti-spoofing* dan log forensik berantai **SHA-256 (*tamper-evident ledger*)**.

---

## Fitur Utama

- **Inline Deep Packet Inspection (Suricata 7 IPS via `NFQUEUE`):** Memutus paket *stealth port scan*, *service backdoor*, *web command injection*, dan *brute-force flood* secara sinkron (`SID 9000001–9000030`) sebelum mencapai host target.
- **Zero-Dependency Deception Layer (`honeypot/`):** Sensor umpan `asyncio` multi-port (`2121` FTP, `2222` SSH, `2323` Telnet, `8080` HTTP Admin) yang diikat eksklusif pada antarmuka internal `10.10.10.1` dengan *per-IP concurrency & sliding-window rate limiter*.
- **SIEM Correlation & Closed-Loop Telemetry (`wazuh/`):** Aturan korelasi kustom (`Rule ID 100100–100150`) dengan pemetaan **MITRE ATT&CK** otomatis serta umpan balik status mitigasi (*closed-loop* anti-feedback-loop) ke Wazuh Dashboard.
- **Adaptive Repeat-Offender Mitigation (`engine/`):** Daemon *least-privilege* (`CAP_NET_ADMIN` tanpa proses root penuh) yang menaikkan durasi blokir secara otomatis berdasarkan riwayat residivis dalam 24 jam (`1h` → `6h` → `24h`).
- **Anti-Spoofing & Immutable Whitelist Guardrails:** Validasi subnet sumber di `nftables` serta proteksi berlapis terhadap jalur manajemen *out-of-band* (`192.168.56.0/24`) dan infrastruktur DNS/gateway upstream dari serangan *weaponized spoofing*.
- **SHA-256 Tamper-Evident Forensic Ledger & `socctl` CLI:** Setiap keputusan blokir/unban ditautkan secara kriptografis (`prev_hash` → `entry_hash`) dan dapat diverifikasi keutuhannya kapan saja dengan `socctl verify-chain`.

---

## 1. Arsitektur & Segmentasi Jaringan

```mermaid
flowchart LR
    subgraph EXT["Outbound Plane (enp0s3)"]
        NAT["Upstream NAT Gateway"]
    end

    subgraph MGMT["Management Plane (enp0s8 - Immutable Whitelist)"]
        ADMIN["Analyst SSH & Wazuh SIEM UI (192.168.56.0/24)"]
    end

    subgraph LAN["Protected Internal LAN (enp0s9 - 10.10.10.0/24)"]
        THREAT["Lateral Threat / Scanner"]
        TARGET["Protected Internal Server"]
    end

    subgraph SOC["SOC Gateway & Active Defense Core"]
        NFT["nftables (inet soc_filter)<br/>Anti-Spoof + whitelist_ips + blocked_ips"]
        SUR["Suricata 7 Inline IPS<br/>(NFQUEUE 0 / SID 9000001-9000030)"]
        HP["Asyncio Deception Honeypot<br/>10.10.10.1:{2121,2222,2323,8080}"]
        WAZ["Wazuh Manager & Indexer<br/>(Rules 100100-100150)"]
        ENG["Active Defense Engine<br/>(Adaptive Tiers: 1h -> 6h -> 24h)"]
        AUD["SHA-256 Hash-Chained Ledger<br/>(active_defense_audit.jsonl)"]
    end

    THREAT -->|"Traffic"| NFT
    NFT -->|"Queue 0"| SUR
    SUR -->|"Clean Traffic"| TARGET
    THREAT -->|"Decoy Probe"| HP
    SUR -->|"eve.json"| WAZ
    HP -->|"honeypot.json"| WAZ
    WAZ -->|"alerts.json (Level >= 10)"| ENG
    ENG -->|"nft add element"| NFT
    ENG -->|"SHA-256 Chain"| AUD
    AUD -->|"Closed-Loop (Rules 100140-100145)"| WAZ
    ADMIN -.->|"Out-of-Band HTTPS/SSH"| SOC
```

### Kebijakan Zona Jaringan
| Interface | Subnet / Alamat | Zona Keamanan | Kebijakan Isolasi & Guardrail |
| :--- | :--- | :--- | :--- |
| `enp0s3` | DHCP (`NAT`) | Outbound Plane | Hanya trafik keluar; tanpa ekspos port manajemen atau Honeypot |
| `enp0s8` | `192.168.56.10/24` | Management Plane | **Immutable Whitelist (`192.168.56.0/24`)** — akses SSH & SIEM UI |
| `enp0s9` | `10.10.10.1/24` | Internal `soc-lan` | Anti-spoof `!= 10.10.10.0/24 drop`, bind eksklusif Honeypot, & `NFQUEUE 0` |

---

## 2. Matriks Deteksi & Pemetaan MITRE ATT&CK

| Lapisan | ID Aturan | Vektor Ancaman yang Ditangkal | MITRE ATT&CK | Respons Sistem |
| :--- | :--- | :--- | :--- | :--- |
| **Suricata IPS** | `SID 9000002–9000008` | Nmap Xmas, NULL, FIN, SYN-FIN, SYN-RST, SYN Flood, Maimon Scan | `T1046`, `T1595.001` | Inline `drop` + Wazuh `100111` (Spoof-Guarded) |
| **Suricata IPS** | `SID 9000009–9000010` | vsFTPd `2.3.4` Backdoor Trigger | `T1190` | Inline `drop` + Wazuh `100112` (L12) → Block |
| **Suricata IPS** | `SID 9000011–9000017` | HTTP Command Injection, Path Traversal, PHP-CGI, Shellshock | `T1190`, `T1059` | Inline `drop` + Wazuh `100112` (L12) → Block |
| **Suricata IPS** | `SID 9000018–9000025`, `9000029–9000030` | UnrealIRCd, Distccd, Samba, Ingreslock, Tomcat WAR, Java RMI, PostgreSQL, MySQL, Ruby DRb | `T1190`, `T1210` | Inline `drop` + Wazuh `100112` (L12) → Block |
| **Suricata IPS** | `SID 9000026–9000028` | VNC (`5900`), FTP (`21`), & SSH (`22`) Brute-Force Flood | `T1110` | Inline `drop` + Wazuh `100113` (L12) → Block |
| **Deception** | `Rule 100100–100110` | Koneksi / payload pada port umpan `2121`, `2222`, `2323`, `8080` | `T1046`, `T1021`, `T1110`, `T1190` | High-Confidence Level `12` → Instant Block |
| **SIEM Burst** | `Rule 100120, 100121, 100150` | `>= 5` alert Suricata dari `src_ip` yang sama dalam `30` detik | `T1046`, `T1110`, `T1595` | Eskalasi ke Level `12` → Adaptive Block |
| **Closed-Loop** | `Rule 100130, 100140–100145` | Audit eksekusi `nftables`, *repeat offender*, whitelist, & `emergency_unblock` | `T1562.004` | Pelacakan MTTR & jejak audit di SIEM |

---

## 3. Struktur Repositori

```text
SOC_Project/
├── Makefile                          # Target orkestrasi pengujian, deployment, & pelaporan
├── config/
│   ├── logrotate/soc-server          # Rotasi otomatis log honeypot & audit forensik
│   ├── nftables/soc-firewall.nft     # Ruleset kernel (anti-spoof, blocked_ips, whitelist_ips, NFQUEUE)
│   ├── sysctl/99-soc-forwarding.conf # Konfigurasi IPv4 forwarding & TCP SYN cookies
│   └── systemd/                      # Unit layanan soc-honeypot, soc-engine, & soc-report.{service,timer}
├── docs/playbooks/                   # SOP Incident Response (PB-01 s/d PB-03)
├── engine/                           # Daemon Active Defense Engine (Python 3.11+, stdlib-only)
│   ├── config.py                     # Konfigurasi terpusat, whitelist, & proteksi infrastruktur
│   ├── escalation.py                 # Pelacak residivis & eskalasi adaptif (1h -> 6h -> 24h)
│   ├── watcher.py                    # Inode-safe incremental JSONL tailer untuk alerts.json
│   ├── blocker.py                    # Eksekutor nftables bebas shell injection
│   ├── notifier.py                   # SHA-256 hash-chained logger, spoof/loop guard, & webhook
│   └── main.py                       # Entrypoint daemon & graceful signal handler
├── honeypot/                         # Lapisan Deception multi-port khusus 10.10.10.1
│   ├── config/honeypot.json          # Definisi banner decoy & batas per-IP rate limit
│   └── listener.py                   # Server asyncio dengan PerIpConnectionGuard
├── scripts/
│   ├── deploy_configs.sh             # Deployment atomik dengan validasi sintaks & rollback otomatis
│   ├── verify_e2e.sh                 # Pengujian otomatis pipeline end-to-end
│   ├── healthcheck.sh                # Diagnostik layanan, JVM heap, socket, & nftables
│   ├── emergency_unblock.sh          # Flush darurat set blocked_ips (+ log audit syslog)
│   ├── socctl.py                     # CLI operasional analis SOC (/usr/local/bin/socctl)
│   └── soc_report.py                 # Generator laporan ancaman eksekutif berformat Markdown
├── suricata/rules/local.rules        # 30 aturan IPS inline kustom (SID 9000001-9000030)
├── tests/                            # 23 automated unit & rule validation tests (unittest)
└── wazuh/
    ├── decoders/local_decoder.xml    # Decoder syslog operasional SOC
    └── rules/local_rules.xml         # Aturan korelasi Wazuh (Rule ID 100100-100150)
```

---

## 4. Instalasi & Penggunaan Cepat

### Validasi, Deployment Atomik, & Verifikasi End-to-End
```bash
git clone https://github.com/Indracahya-sec/SOC_Project.git
cd SOC_Project

# 1. Jalankan syntax check, validasi Suricata -T, & 23 unit test tanpa hak root
python3 scripts/socctl.py check

# 2. Deploy seluruh konfigurasi secara atomik & aktifkan layanan (+ pasang /usr/local/bin/socctl)
sudo bash scripts/deploy_configs.sh

# 3. Jalankan pengujian otomatis end-to-end
sudo bash scripts/verify_e2e.sh
```

### CLI Operasional Analis (`socctl`)
```bash
socctl watch                                          # Pantau serangan & blokir secara live (format kartu berwarna)
socctl status                                         # Ringkasan kesehatan layanan & counter telemetri
sudo socctl bans                                      # Tabel IP yang sedang diblokir beserta sisa timeout
sudo socctl ban 10.10.10.55 --timeout 4h --reason "IR containment"
sudo socctl unban 10.10.10.55                         # Melepas blokir satu IP tertentu
socctl audit -l --limit 10                            # Tampilkan riwayat forensik beserta rantai hash SHA-256
socctl verify-chain                                   # Verifikasi keutuhan kriptografis log audit (anti-tamper)
socctl stats                                          # Statistik Top Attacker IPs, port umpan, & rule teratas
socctl report --all --archive                         # Buat laporan eksekutif Markdown di logs/reports/daily-latest.md
```

*(Opsional: Set variabel environment `SOC_WEBHOOK_URL="https://..."` pada unit `soc-engine` untuk mengirim notifikasi pemblokiran real-time ke Slack, Discord, atau endpoint webhook JSON).*

---

## 5. Incident Response Playbooks

- [PB-01: High-Confidence Deception Sensor Intrusion (`soc-honeypot`)](docs/playbooks/PB-01-honeypot-intrusion.md)
- [PB-02: Suricata Inline IPS Exploit & Brute-Force Burst](docs/playbooks/PB-02-active-exploit-and-bruteforce.md)
- [PB-03: False-Positive Unban & Emergency Firewall Recovery](docs/playbooks/PB-03-false-positive-and-emergency-recovery.md)
