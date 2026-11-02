# OA SIP — Passive VoIP Recorder

[![Rust](https://img.shields.io/badge/Rust-1.70%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)]()

> **🇹🇷 Türkçe** · **🇬🇧 English**
>
> Ağ trafiğinden SIP/RTP çağrılarını yakalayıp stereo WAV olarak kaydeden pasif VoIP kayıt aracı.
>
> A passive VoIP recording tool that captures SIP/RTP calls from network traffic and saves them as stereo WAV files.

---

## 📖 İçindekiler / Table of Contents

- [Özellikler / Features](#-özellikler--features)
- [Mimari / Architecture](#-mimari--architecture)
- [Sistem Gereksinimleri / System Requirements](#-sistem-gereksinimleri--system-requirements)
- [Kurulum / Installation](#-kurulum--installation)
- [Kullanım / Usage](#-kullanım--usage)
- [Yapılandırma / Configuration](#-yapılandırma--configuration)
- [Dinleme ve Kayıt Senaryoları / Listening & Recording Scenarios](#-dinleme-ve-kayıt-senaryoları--listening--recording-scenarios)
- [Çıktı Formatı / Output Format](#-çıktı-formatı--output-format)
- [Sorun Giderme / Troubleshooting](#-sorun-giderme--troubleshooting)
- [Lisans / License](#-lisans--license)

---

## ✨ Özellikler / Features

### 🇹🇷 Türkçe

| Özellik | Açıklama |
|---------|----------|
| **Pasif Dinleme** | Ağ trafiğine müdahale etmeden, promiscuous modda pasif olarak SIP/RTP paketlerini yakalar |
| **SIP Protokol Analizi** | INVITE, 200 OK, ACK ve BYE mesajlarını regex tabanlı ayrıştırma ile işler |
| **SDP Çözümleme** | Oturum bilgilerinden (SDP) ses IP adresi, port ve codec bilgilerini otomatik çıkarır |
| **RTP Ses Yakalama** | Gerçek zamanlı RTP paket yakalama ve G.711 (A-law / U-law) ses kodu çözme |
| **Stereo WAV Kayıt** | Arayan (sol kanal) ve aranan (sağ kanal) ayrı stereo kanallarında kaydedilir |
| **Zaman Damgası Tabanlı Senkronizasyon** | RTP zaman damgalarıyla her iki kanalın mükemmel hizalanması |
| **Otomatik Zaman Aşımı** | BYE paketi gelmese bile RTP sessizlik zaman aşımında çağrıyı otomatik kapatır |
| **Otomatik NIC Algılama** | IP adresi olmayan ağ arayüzünü otomatik bulur (sniffer NIC) |
| **Çalışma Zamanı Yapılandırma** | `config.ini` ile yeniden derleme gerektirmeden tüm ayarlar yapılandırılabilir |
| **BPF Filtreleme** | Berkeley Packet Filter ile yakalanan trafiği filtreleme (subnet, IP, port) |
| **Çoklu Çağrı Desteği** | Eşzamanlı olarak birden fazla çağrıyı takip eder ve kaydeder |
| **Yüksek Performans** | Rust + async (Tokio) mimarisi ile düşük gecikme ve yüksek verimlilik |

### 🇬🇧 English

| Feature | Description |
|---------|-------------|
| **Passive Sniffing** | Captures SIP/RTP packets passively in promiscuous mode without interfering with network traffic |
| **SIP Protocol Analysis** | Processes INVITE, 200 OK, ACK, and BYE messages with regex-based parsing |
| **SDP Extraction** | Automatically extracts audio IP address, port, and codec from Session Description Protocol |
| **RTP Audio Capture** | Real-time RTP packet capture and G.711 (A-law / U-law) audio decoding |
| **Stereo WAV Recording** | Caller (left channel) and callee (right channel) are recorded in separate stereo channels |
| **Timestamp-Based Sync** | Perfect alignment of both channels using RTP timestamps |
| **Auto Timeout** | Automatically closes calls on RTP silence timeout, even if BYE packet is missed |
| **Auto NIC Detection** | Automatically finds network interfaces without IP address (sniffer NIC) |
| **Runtime Configuration** | All settings configurable via `config.ini` without recompilation |
| **BPF Filtering** | Filter captured traffic with Berkeley Packet Filters (subnet, IP, port) |
| **Multi-Call Support** | Tracks and records multiple concurrent calls simultaneously |
| **High Performance** | Low-latency, high-throughput architecture with Rust + async (Tokio) |

---

## 🏗 Mimari / Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                     OA SIP — Passive VoIP Recorder           │
├──────────────────────────────────────────────────────────────┤
│                                                              │
│   ┌─────────────┐    ┌──────────────┐    ┌───────────────┐  │
│   │   Network    │───▶│  Packet      │───▶│ Call Manager  │  │
│   │   (pcap)     │    │  Parser      │    │ (SIP State    │  │
│   │              │    │  SIP/SDP/RTP │    │  Machine)     │  │
│   └─────────────┘    └──────────────┘    └───────┬───────┘  │
│                                                   │          │
│                                          ┌────────▼────────┐ │
│                                          │ Audio Processor │ │
│                                          │ G.711 → PCM    │ │
│                                          │ Stereo WAV     │ │
│                                          └────────────────┘ │
│                                                              │
│   config.ini ──▶ Runtime Configuration                      │
└──────────────────────────────────────────────────────────────┘
```

### Modüller / Modules

| Modül / Module | Dosya / File | Açıklama / Description |
|---|---|---|
| **Main** | `src/main.rs` | Giriş noktası, yapılandırma, pcap yakalama döngüsü / Entry point, config, pcap capture loop |
| **Packet Parser** | `src/packet_parser.rs` | Ethernet/IP/UDP, SIP, SDP, RTP ayrıştırma / Ethernet/IP/UDP, SIP, SDP, RTP parsing |
| **Call Manager** | `src/call_manager.rs` | Çağrı durumu yönetimi, RTP zaman damgası tabanlı ses karıştırma / Call state management, RTP timestamp-based audio mixing |
| **Audio Processor** | `src/audio_processor.rs` | G.711 kod çözme, stereo WAV yazma / G.711 decoding, stereo WAV writing |

---

## 💻 Sistem Gereksinimleri / System Requirements

### Donanım / Hardware

| Bileşen / Component | Minimum | Önerilen / Recommended |
|---|---|---|
| **İşlemci / CPU** | 1 GHz, tek çekirdek / 1 GHz single-core | 2+ GHz, çok çekirdekli / 2+ GHz multi-core |
| **RAM** | 128 MB | 512 MB+ (çoklu eşzamanlı çağrı için / for concurrent calls) |
| **Disk** | 10 MB (program) | SSD önerilir / SSD recommended (WAV I/O) |
| **Ağ / Network** | Ethernet NIC | İkinci NIC (pasif sniffer) / Dual NIC (passive sniffer) |

### Yazılım / Software

| Gereksinim / Requirement | Windows | Linux | macOS |
|---|---|---|---|
| **Paket Yakalama / Packet Capture** | [Npcap](https://npcap.com/) | libpcap (`apt install libpcap-dev`) | libpcap (önceden yüklü / pre-installed) |
| **Rust Toolchain** | rustc 1.70+ | rustc 1.70+ | rustc 1.70+ |
| **Yönetici Yetkisi / Admin Rights** | ✅ Zorunlu / Required | ✅ `sudo` veya `cap_net_raw` | ✅ `sudo` veya / or `BPF` group |
| **İşletim Sistemi / OS** | Windows 10+ | Ubuntu 20.04+ / Debian 11+ | macOS 12+ |

### Ağ Gereksinimleri / Network Requirements

🇹🇷 **Türkçe:**
- VoIP trafiğini görebilen bir ağ arayüzü gereklidir
- İdeal senaryo: port mirroring (SPAN) ile yapılandırılmış bir switch portuna bağlı NIC
- NIC promiscuous moda geçebilmelidir

🇬🇧 **English:**
- A network interface that can see VoIP traffic is required
- Ideal scenario: NIC connected to a switch port configured with port mirroring (SPAN)
- NIC must support promiscuous mode

---

## 📦 Kurulum / Installation

### Kaynaktan Derleme / Build from Source

```bash
# Depoyu klonlayın / Clone the repository
git clone https://github.com/oaonuraksoy/oa_sip.git
cd oa_sip

# Release modunda derleyin / Build in release mode
cargo build --release

# Çalıştırılabilir dosya: target/release/oa_sip (Linux/macOS) veya oa_sip.exe (Windows)
# Executable: target/release/oa_sip (Linux/macOS) or oa_sip.exe (Windows)
```

### Çalıştırma Öncesi Hazırlık / Pre-Run Setup

**Windows:**
```powershell
# Npcap'i yükleyin (WinPcap uyumlu modda) / Install Npcap (WinPcap compatible mode)
# https://npcap.com/ adresinden indirin / Download from https://npcap.com/

# config.ini dosyasını executable yanına kopyalayın
# Copy config.ini next to the executable
copy config.ini target\release\
```

**Linux:**
```bash
# libpcap-dev kurun / Install libpcap-dev
sudo apt install libpcap-dev

# Programı sudo ile çalıştırın VEYA capability ayarlayın
# Run with sudo OR set capability
sudo setcap cap_net_raw+ep target/release/oa_sip

# config.ini dosyasını kopyalayın / Copy config.ini
cp config.ini target/release/
```

**macOS:**
```bash
# libpcap zaten yüklü / libpcap is pre-installed
# config.ini dosyasını kopyalayın / Copy config.ini
cp config.ini target/release/
```

---

## 🚀 Kullanım / Usage

### Temel Kullanım / Basic Usage

```bash
# Varsayılan config.ini ile çalıştır (executable yanında)
# Run with default config.ini (next to executable)
sudo ./oa_sip

# Windows'ta / On Windows (Yönetici olarak cmd açın / Open cmd as Administrator)
oa_sip.exe
```

### Özel Yapılandırma / Custom Configuration

```bash
# Farklı bir config dosyası belirt / Specify a different config file
sudo ./oa_sip --config /etc/oa_sip/config.ini

# Windows
oa_sip.exe --config C:\VoIP\config.ini
```

### Komut Satırı Argümanları / Command Line Arguments

| Argüman / Argument | Açıklama / Description | Örnek / Example |
|---|---|---|
| `--config <path>` | Yapılandırma dosyası yolu / Configuration file path | `--config /path/to/config.ini` |

> **Not / Note:** Eğer `--config` belirtilmezse, program sırasıyla şu konumlara bakar:
> If `--config` is not specified, the program looks in these locations in order:
> 1. Çalıştırılabilir dosyanın yanındaki `config.ini` / `config.ini` next to the executable
> 2. Mevcut çalışma dizinindeki `config.ini` / `config.ini` in the current working directory

### Log Çıktısı Örneği / Example Log Output

```
2025-02-19T09:00:00.123 INFO  === OA SIP — Passive VoIP Recorder ===
2025-02-19T09:00:00.124 INFO  📄 Config loaded from: config.ini
2025-02-19T09:00:00.130 INFO  Auto-selected NIC with no IP: eth1
2025-02-19T09:00:00.135 INFO  📡 Capture started (BPF: 'udp', promiscuous mode)
2025-02-19T09:00:00.136 INFO  🔄 Processing loop started (SIP port: 5060)
2025-02-19T09:00:05.200 INFO  📞 INVITE: Call-ID=abc123@pbx From=1001 To=1002 CallerPort=10000
2025-02-19T09:00:05.210 INFO  ✅ 200 OK: Call-ID=abc123@pbx CalleePort=20000
2025-02-19T09:00:05.215 INFO  🔗 ACK: Call-ID=abc123@pbx — Call established
2025-02-19T09:00:35.500 INFO  📴 BYE: Call-ID=abc123@pbx
2025-02-19T09:00:35.510 INFO  💾 Saved: 20250219_090005_1001_1002.wav (~30s, Call-ID=abc123@pbx)
```

---

## ⚙️ Yapılandırma / Configuration

Tüm ayarlar `config.ini` dosyasından okunur. Aşağıda her bölüm ve parametre açıklanmıştır.

All settings are read from the `config.ini` file. Each section and parameter is described below.

### `[network]` — Ağ Ayarları / Network Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `interface` | *(otomatik / auto)* | Yakalama yapılacak ağ arayüzü. Boş bırakılırsa IP'siz NIC otomatik algılanır | Network interface for capture. Auto-detects NIC without IP if left empty |
| `bpf_filter` | `udp` | Berkeley Packet Filter ifadesi | Berkeley Packet Filter expression |

**BPF Filtre Örnekleri / BPF Filter Examples:**

```ini
bpf_filter = udp                       # Tüm UDP trafiği / All UDP traffic
bpf_filter = udp port 5060             # Sadece SIP / SIP only
bpf_filter = udp and host 10.0.0.1     # Belirli IP / Specific IP
bpf_filter = udp and net 10.0.0.0/24   # Belirli subnet / Specific subnet
```

### `[sip]` — SIP Ayarları / SIP Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `sip_port` | `5060` | SIP sinyalizasyon portu | SIP signaling port |

### `[audio]` — Ses Ayarları / Audio Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `codec` | `auto` | Ses codec'i: `auto`, `pcma` (G.711 A-law) veya `pcmu` (G.711 U-law) | Audio codec: `auto`, `pcma` (G.711 A-law), or `pcmu` (G.711 U-law) |
| `sample_rate` | `8000` | WAV dosyası sample rate (Hz). G.711 standardı 8000 Hz | WAV file sample rate (Hz). G.711 standard is 8000 Hz |

### `[recording]` — Kayıt Ayarları / Recording Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `output_dir` | `recordings` | Kayıt dosyalarının kaydedileceği klasör | Output directory for recording files |
| `filename_format` | `{timestamp}_{from}_{to}.wav` | Dosya adı formatı | Filename format |

**Dosya Adı Değişkenleri / Filename Variables:**

| Değişken / Variable | Açıklama (TR) | Description (EN) |
|---|---|---|
| `{timestamp}` | `YYYYMMDD_HHMMSS` formatında zaman damgası | Timestamp in `YYYYMMDD_HHMMSS` format |
| `{from}` | Arayan numarası | Caller number |
| `{to}` | Aranan numarası | Callee number |
| `{callid}` | Kısaltılmış SIP Call-ID | Shortened SIP Call-ID |

### `[timeout]` — Zaman Aşımı Ayarları / Timeout Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `rtp_timeout_secs` | `10` | RTP sessizlik zaman aşımı (saniye). Bu süre boyunca RTP gelmezse çağrı kapatılır | RTP silence timeout (seconds). Call is closed if no RTP received for this duration |
| `check_interval_secs` | `1` | Zaman aşımı kontrol aralığı (saniye) | Timeout check interval (seconds) |

### `[logging]` — Log Ayarları / Log Settings

| Parametre / Parameter | Varsayılan / Default | Açıklama (TR) | Description (EN) |
|---|---|---|---|
| `log_level` | `info` | Log seviyesi: `error`, `warn`, `info`, `debug`, `trace` | Log level: `error`, `warn`, `info`, `debug`, `trace` |

---

## 🎯 Dinleme ve Kayıt Senaryoları / Listening & Recording Scenarios

### ✅ Dinleme ve Kayıt YAPILABİLİR / CAN Listen and Record

| # | Senaryo (TR) | Scenario (EN) | Açıklama / Details |
|---|---|---|---|
| 1 | **Port Mirroring / SPAN** | **Port Mirroring / SPAN** | Switch üzerinde SPAN portu yapılandırılır, sniffer NIC bu porta bağlanır. En güvenilir yöntem. / Configure SPAN port on switch, connect sniffer NIC. Most reliable method. |
| 2 | **Network TAP** | **Network TAP** | Fiziksel TAP cihazı ile pasif trafik kopyalama. Ağ performansını etkilemez. / Passive traffic copy with physical TAP device. No network performance impact. |
| 3 | **Hub Tabanlı Ağ** | **Hub-Based Network** | Hub tüm trafiği tüm portlara iletir, herhangi bir porta bağlı NIC tüm trafiği görebilir. / Hub forwards all traffic to all ports; any connected NIC can see all traffic. |
| 4 | **Aynı Makinede VoIP Sunucu** | **VoIP Server on Same Machine** | PBX/VoIP sunucusu ile aynı makinede çalıştırma. Loopback veya yerel NIC dinlenir. / Running on the same machine as PBX/VoIP server. Listen on loopback or local NIC. |
| 5 | **Sanal Ortam (VM/Container)** | **Virtual Environment (VM/Container)** | Sanal switch'in promiscuous modda yapılandırılması ile VM trafiği yakalanabilir. / VM traffic can be captured by configuring virtual switch in promiscuous mode. |
| 6 | **Linux Bridge/OVS** | **Linux Bridge/OVS** | Linux bridge veya Open vSwitch ile trafik aynalama. / Traffic mirroring with Linux bridge or Open vSwitch. |

### ❌ Dinleme ve Kayıt YAPILAMAZ / CANNOT Listen and Record

| # | Senaryo (TR) | Scenario (EN) | Neden / Reason |
|---|---|---|---|
| 1 | **Şifrelenmiş Trafik (SRTP/TLS)** | **Encrypted Traffic (SRTP/TLS)** | SRTP ile şifrelenmiş ses verileri çözülemez / Encrypted audio data via SRTP cannot be decoded |
| 2 | **Farklı Subnet / VLAN** | **Different Subnet / VLAN** | Trafik sniffer NIC'e ulaşmaz (port mirroring olmadan) / Traffic doesn't reach sniffer NIC (without port mirroring) |
| 3 | **NAT Arkasındaki Cihazlar** | **Devices Behind NAT** | SDP'deki IP/port bilgileri iç ağ adresleri olabilir ve RTP akışı yakalanamayabilir / SDP IP/port may be internal addresses and RTP stream may not be capturable |
| 4 | **G.711 Dışı Codec'ler** | **Non-G.711 Codecs** | Sadece G.711 A-law (PCMA) ve U-law (PCMU) desteklenir. G.729, Opus vb. desteklenmez / Only G.711 A-law (PCMA) and U-law (PCMU) supported. G.729, Opus etc. not supported |
| 5 | **WebRTC Çağrıları** | **WebRTC Calls** | WebRTC, SRTP ve ICE kullanır; standart SIP/RTP akışı yoktur / WebRTC uses SRTP and ICE; no standard SIP/RTP flow |

### 🔧 Tipik Kullanım Senaryoları / Typical Use Cases

🇹🇷 **Türkçe:**

1. **Çağrı Merkezi Kalite Kontrol** — Müşteri temsilcisi görüşmelerinin kalite kontrolü için pasif kayıt
2. **VoIP Sorun Giderme** — SIP/RTP trafik analizi ve ses kalitesi sorunlarını tespit etme
3. **Uyumluluk ve Denetim** — Yasal gereksinimler doğrultusunda çağrı kaydı tutma
4. **PBX Geliştirme ve Test** — Asterisk, FreeSWITCH, 3CX gibi PBX sistemleri geliştirme sırasında çağrı yakalama
5. **Telekomünikasyon Eğitimi** — SIP/RTP protokollerini öğrenme ve analiz etme
6. **Ağ Güvenliği Denetimi** — VoIP trafiğini izleme ve anomali tespiti

🇬🇧 **English:**

1. **Call Center Quality Control** — Passive recording of agent conversations for quality assurance
2. **VoIP Troubleshooting** — SIP/RTP traffic analysis and audio quality issue detection
3. **Compliance & Audit** — Maintaining call recordings per legal requirements
4. **PBX Development & Testing** — Call capture during Asterisk, FreeSWITCH, 3CX development
5. **Telecom Education** — Learning and analyzing SIP/RTP protocols
6. **Network Security Audit** — Monitoring VoIP traffic and anomaly detection

---

## 📁 Çıktı Formatı / Output Format

### WAV Dosyası Özellikleri / WAV File Specifications

| Özellik / Property | Değer / Value |
|---|---|
| **Format** | WAV (PCM) |
| **Kanallar / Channels** | 2 (Stereo) |
| **Sample Rate** | 8000 Hz |
| **Bit Derinliği / Bit Depth** | 16-bit |
| **Sol Kanal / Left Channel** | Arayan (Caller) |
| **Sağ Kanal / Right Channel** | Aranan (Callee) |

### Dosya Adı Örneği / Filename Example

```
20250219_090005_1001_1002.wav
│         │      │    │
│         │      │    └── Aranan / Callee
│         │      └── Arayan / Caller
│         └── Saat / Time (HHMMSS)
└── Tarih / Date (YYYYMMDD)
```

---

## 🔧 Sorun Giderme / Troubleshooting

### 🇹🇷 Türkçe

| Sorun | Çözüm |
|-------|-------|
| `Failed to list network devices` | **Windows:** Npcap yüklü mü kontrol edin. **Linux:** `sudo apt install libpcap-dev` |
| `Failed to open capture` | Yönetici/root yetkisi ile çalıştırın |
| Hiç çağrı yakalanmıyor | 1) NIC doğru mu? 2) BPF filtresi çok dar mı? 3) VoIP trafiği bu NIC'ten geçiyor mu? |
| WAV dosyası boş / bozuk | 1) Codec ayarını kontrol edin (`auto` önerilir) 2) RTP trafiği yakalanamıyor olabilir 3) SRTP kullanılıyor olabilir |
| Çağrı yarıda kesiliyor | `rtp_timeout_secs` değerini artırın (örn: 30) |
| Yüksek CPU kullanımı | BPF filtresini daraltın (örn: `udp port 5060 or udp portrange 10000-20000`) |

### 🇬🇧 English

| Problem | Solution |
|---------|----------|
| `Failed to list network devices` | **Windows:** Check if Npcap is installed. **Linux:** `sudo apt install libpcap-dev` |
| `Failed to open capture` | Run with administrator/root privileges |
| No calls captured | 1) Correct NIC? 2) BPF filter too restrictive? 3) Is VoIP traffic passing through this NIC? |
| WAV file empty / corrupted | 1) Check codec setting (`auto` recommended) 2) RTP traffic may not be captured 3) SRTP may be in use |
| Call cut short | Increase `rtp_timeout_secs` (e.g., 30) |
| High CPU usage | Narrow BPF filter (e.g., `udp port 5060 or udp portrange 10000-20000`) |

---

## 📐 Proje Yapısı / Project Structure

```
oa_sip/
├── Cargo.toml              # Rust proje tanımı ve bağımlılıklar / Project manifest & dependencies
├── config.ini              # Çalışma zamanı yapılandırma / Runtime configuration
├── src/
│   ├── main.rs             # Giriş noktası, pcap yakalama / Entry point, pcap capture
│   ├── lib.rs              # Modül bildirimleri / Module declarations
│   ├── packet_parser.rs    # SIP/SDP/RTP ayrıştırma / SIP/SDP/RTP parsing
│   ├── call_manager.rs     # Çağrı durum yönetimi / Call state management
│   └── audio_processor.rs  # G.711 çözme, WAV yazma / G.711 decoding, WAV writing
└── recordings/             # Kayıt çıktı dizini / Recording output directory
```

---

## 🧰 Bağımlılıklar / Dependencies

| Paket / Crate | Sürüm / Version | Amaç (TR) | Purpose (EN) |
|---|---|---|---|
| `pcap` | 2.2 | Ağ paket yakalama | Network packet capture |
| `etherparse` | 0.16 | Ethernet/IP/UDP katman ayrıştırma | Ethernet/IP/UDP layer parsing |
| `tokio` | 1.x | Asenkron çalışma zamanı | Async runtime |
| `hound` | 3.5 | WAV dosyası okuma/yazma | WAV file reading/writing |
| `chrono` | 0.4 | Tarih/saat işleme | Date/time handling |
| `dashmap` | 6.x | Thread-safe eşzamanlı HashMap | Thread-safe concurrent HashMap |
| `regex` | 1.x | SIP/SDP başlık ayrıştırma | SIP/SDP header parsing |
| `configparser` | 3.x | INI dosyası okuma | INI file reading |
| `log` + `env_logger` | 0.4 / 0.11 | Yapılandırılabilir loglama | Configurable logging |

---

## ⚠️ Yasal Uyarı / Legal Disclaimer

🇹🇷 **Türkçe:**

> Bu yazılım yalnızca yasal amaçlarla kullanılmalıdır. Çağrı kaydı birçok ülke ve bölgede yasal düzenlemelere tabidir. Kullanmadan önce yerel yasalarınızı kontrol edin. Yetkisiz telefon dinleme yasa dışıdır. Bu yazılımın kullanımından doğabilecek yasal sorumluluk tamamen kullanıcıya aittir.

🇬🇧 **English:**

> This software must be used only for lawful purposes. Call recording is subject to legal regulations in many countries and regions. Check your local laws before use. Unauthorized wiretapping is illegal. The user bears full legal responsibility for the use of this software.

---

## 📝 Lisans / License

Bu proje MIT lisansı altında lisanslanmıştır. / This project is licensed under the MIT License.

---

<p align="center">
  <b>OA SIP</b> — Passive VoIP Recorder<br>
  Rust ile geliştirilmiştir / Built with Rust 🦀
</p>


---

## 👨‍💻 Mimari & Geliştirici / Architected by Onur Aksoy

Bu proje **Onur Aksoy** (*Kıdemli Yazılım Mimarı & Yapay Zeka Yerel Geliştirici — a.k.a. Hackonomist*) tarafından tasarlanmış ve geliştirilmiştir.

- 🌐 **Resmi Web Sitesi & Mimari Vaka Analizleri:** [https://onuraksoy.com.tr](https://onuraksoy.com.tr)
- 🇬🇧 **English Portfolio & Architecture Case Studies:** [https://onuraksoy.com.tr/en/](https://onuraksoy.com.tr/en/)
- 💼 **LinkedIn:** [linkedin.com/in/oaonuraksoy](https://linkedin.com/in/oaonuraksoy) • **GitHub:** [@oaonuraksoy](https://github.com/oaonuraksoy)
