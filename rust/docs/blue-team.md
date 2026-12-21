# Thiết kế Kiến trúc Giao thức MIRAGE-X (MX1) cho 292VPN — Báo cáo Đội Xanh

**Tác giả:** Đội Xanh (Kiến trúc sư trưởng)  
**Đối tượng áp dụng:** 292VPN thế hệ tiếp theo (`E:\Python\292VPN-X`), triển khai cho Windows client (`292vpn-svc.exe` + Slint UI) và máy chủ Linux VPS (`mx-server`).  
**Ràng buộc cứng đã tuân thủ:** Không eBPF/XDP, không driver kernel tự viết, tương thích Windows 10 cũ, giữ nguyên hợp đồng nâng cấp từ 1.5.x/2.0 (`device_uid`, license DPAPI, Inno AppId, `292VPNService`), phát hành beta trong ~16 tuần với đội dev nhỏ.

---

## 1. Chẩn đoán thực tế nhược điểm của hệ giao thức & stack 292VPN hiện tại

Khác với bảng so sánh lý thuyết trong bản nháp MIRAGE-X gốc, các nhược điểm dưới đây được rút ra trực tiếp từ mã nguồn `E:\Python\292VPN-Rust` (`singbox.rs`, `share_link.rs`, `health.rs`, `manager.rs`, `wfp.rs`) và vận hành thực tế tại thị trường UAE/VN.

### 1.1 Nhược điểm do giao thức (Protocol-level)

| # | Giao thức hiện tại | Bản chất lỗi kỹ thuật | Triệu chứng thật trên máy user (UAE/VN) |
|---|---|---|---|
| P1 | **Hysteria2 (Brutal CC)** | Dùng kiểm soát tắc nghẽn tốc độ cố định (`up_mbps`/`down_mbps` trong `share_link.rs:80-81`), không giảm nhịp khi nhà mạng áp policer. | Watchdog QoS của nhà mạng UAE (Etisalat/du) hoặc ISP VN giờ cao điểm phát hiện burst UDP bất thường → bóp băng thông hoặc blackhole 5-tuple UDP trong 30–120 giây. Laptop tốn pin, nóng máy do gửi gói liên tục khi nghẽn. |
| P2 | **Hysteria2 / WireGuard thuần UDP** | Không có cơ chế tự chuyển sang TCP trong cùng phiên. WireGuard có header plaintext cố định 148 B (Type `0x01`), dễ bị DPI nhận diện tức thì. | Wi-Fi khách sạn/văn phòng hoặc 4G UAE chặn/bóp UDP 443 và dải port-hopping `20000:50000` → kết nối chết hẳn; user buộc phải đổi tay sang node VLESS TCP, rớt toàn bộ cuộc gọi đang chạy. |
| P3 | **VLESS-Reality thuần TCP** | Toàn bộ lưu lượng (kể cả UDP RTP của MicroSIP/Zalo/WhatsApp) bị bọc trong một luồng TCP → hiện tượng TCP-over-TCP và Head-of-Line (HoL) blocking. | Khi mất gói 2–5% (đứt cáp quang biển VN hoặc Wi-Fi yếu), một gói TCP mất làm đóng băng toàn bộ stream 200–800 ms → méo tiếng, trễ thoại > 400 ms, rớt cuộc gọi VoIP. |
| P4 | **VLESS-Reality phụ thuộc SNI mượn & không PQ** | Dựa vào SNI web lớn; chứng chỉ giả có chiều dài record khác origin thật (certificate-length fingerprint); dễ bị TSPU/DPI chặn theo cặp `(SNI, IP)` hoặc blacklist IP VPS. Không có hậu lượng tử (ML-KEM), không tự xoay khóa phiên. | Kết nối treo ở bước TLS handshake khi nhà mạng chặn theo IP/SNI; dữ liệu ghi lại hôm nay có thể bị giải mã sau này (HNDL) nếu lộ khóa tĩnh. |
| P5 | **Shadowsocks / Trojan legacy** | Shadowsocks không có vỏ TLS chuẩn (dễ dính active probing/entropy DPI); Trojan cần domain/cert riêng và vẫn dính HoL blocking của TCP. | Tỷ lệ sống sót thấp tại UAE, chỉ còn vai trò dự phòng thụ động. |

### 1.2 Nhược điểm do kiến trúc client (`292VPN-Rust` + `sing-box 1.14`)

| # | Vị trí trong mã nguồn | Bản chất lỗi kiến trúc | Triệu chứng thật trên máy user |
|---|---|---|---|
| C1 | `crates/engine/src/singbox.rs` & `health.rs` (`PROBE_INTERVAL = 6s`, `PROBE_THRESHOLD = 3`) | `292vpn-svc.exe` quản lý `sing-box.exe` như tiến trình con độc lập, kiểm tra sức khỏe bằng HTTP poll qua Clash API `127.0.0.1:9090`. | Mất tối thiểu **18 giây blackhole** mới phát hiện tunnel chết. Khôi phục bằng cách **kill và spawn lại `sing-box.exe`** → ngắt TUN/socket, rớt toàn bộ cuộc gọi MicroSIP/Zalo và phiên SSH/web. |
| C2 | `crates/core/src/singbox.rs:97-107` | Phải nhân đôi thành 2 outbound độc lập (`proxy-out` và `voip-out`) để tránh tải file đè lên cuộc gọi vì giao thức bên dưới không có priority lane nội tại. | Gấp đôi số lượng handshake và trạng thái trên VPS; nếu ISP bóp theo IP đích thì cả hai outbound vẫn tranh nhau băng thông. |
| C3 | `crates/proto/src/profile.rs` (`Profile::Url`) | Mỗi node bị gắn cứng với một share-link đơn giao thức (`vless://` hoặc `hysteria2://`). | Không thể tự trượt từ UDP sang TCP khi user di chuyển từ Wi-Fi nhà sang mạng công ty chặn UDP. |
| C4 | `rewrite-plan.md` §18 | Không có FEC chọn lọc cho thoại (đã trì hoãn ở v2.0). | Khi đường truyền mất gói 3–6% (cáp biển lỗi / 4G yếu), UDP-over-QUIC vẫn mất trực tiếp 3–6% frame RTP, tiếng bị giật cục. |
| C5 | Ranh giới process Go (`sing-box.exe`) | Binary Go ~35 MB có nguy cơ process mồ côi giữ cổng Clash 9090 (`engine/src/singbox.rs:72-75`), tăng diện tích bề mặt lỗi cấu hình JSON (886 dòng rule phức tạp). | Thời gian kết nối chậm hơn (chạy `sing-box check` + khởi động TUN + chờ Clash API sẵn sàng), tiêu thụ thêm RAM. |

### 1.3 Nhược điểm do vận hành (Operational)

| # | Vấn đề vận hành | Triệu chứng & rủi ro |
|---|---|---|
| O1 | **Hạ tầng server phân mảnh (3x-ui + Xray + Hysteria2 + WireGuard)** | Vận hành 3–4 daemon khác nhau trên mỗi VPS; phải cấu hình tay iptables port-hopping; telemetry không đồng nhất; khó tự động cách ly node lỗi. |
| O2 | **Credential tĩnh cấp qua share-link** | `vless://` UUID và mật khẩu Hysteria2 sống dài hạn; lịch sử repo từng lộ secret (`rewrite-plan.md` §15 Phase 0). Thu hồi thiết bị hiện chỉ dựa vào heartbeat HTTP 15s phía client, VPS không chủ động cắt phiên theo `user_id` nếu client bị sửa. |
| O3 | **Không xoay chuyển transport không gián đoạn** | Muốn đổi một node từ Hysteria2 sang VLESS phải cấp lại config, ngắt kết nối hàng loạt user. |

---

## 2. Lựa chọn tầng kiến trúc giao thức (Quyết định dứt khoát)

### 2.1 So sánh 3 phương án

| Phương án | Chi phí dev | Thời gian tới Beta | Rủi ro bảo mật & ổn định | Đáp ứng bài toán 292VPN |
|---|---|---|---|---|
| **(i) Data plane mới hoàn toàn từ tầng IP/TUN + tự viết QUIC/TLS** | Rất cao (> 25k LOC, tự viết TCP/IP/TUN split-tunneling + crypto transport) | 12–24 tháng | Rất cao (lỗi PMTU, congestion control, Windows per-app routing, lỗ hổng TLS tự chế) | **Loại** — vượt xa ngân sách đội nhỏ, phá vỡ các rule Zalo/WhatsApp/MicroSIP đã kiểm chứng. |
| **(ii) Lớp bao mỏng quanh sing-box hiện có** | Thấp (~2k LOC) | 1–2 tháng | Thấp | **Loại** — không thể làm UDP↔TCP zero-drop migration, không có PQ-KEX ML-KEM-768, không có Selective FEC riêng cho VoIP, vẫn kẹt chu kỳ kill-process 18s. |
| **(iii) Kiến trúc lai: Tầng Phiên MIRAGE-X (MX1) chạy trên Dual-Stack Carrier đã kiểm chứng + Cầu nối nội bộ với sing-box router** | Trung bình (~5k LOC Rust thuần, không `unsafe` ở tầng giao thức) | **3,5–4 tháng** (16 tuần) | Thấp — toàn bộ crypto lõi, QUIC, TLS 1.3 giao cho thư viện đã audit (`quinn`, `rustls`, `aws-lc-rs`) | **CHỌN** — giải quyết 100% nhược điểm P1–P5, C1–C4, O1–O3 mà vẫn giữ nguyên 34/34 golden test split-tunneling. |

### 2.2 Tại sao bác bỏ eBPF/XDP trong bản nháp gốc MIRAGE-X?

1. **Client Windows không có eBPF/XDP ổn định cho userspace VPN** và ràng buộc cứng cấm viết kernel driver.
2. **Server Linux VPS không bị nghẽn ở copy userspace:** Với `aws-lc-rs` (AES-NI / AVX2) và `quinn-udp` (`recvmmsg`/`sendmmsg` + `UDP_GSO`/`UDP_GRO` có sẵn của kernel Linux), một core x86_64 userspace Rust đạt **1,5–3 Gbps** — vượt xa băng thông 100–500 Mbps thực tế của từng VPS VPN. Bỏ eBPF giúp giảm 70% độ phức tạp và loại bỏ rủi ro verifier/kernel-version drift.

### 2.3 Ranh giới trách nhiệm rõ ràng: Tự viết vs Nhường thư viện

```
┌─────────────────────────────────────────────────────────────────────────┐
│                      292vpn-svc.exe (LocalSystem)                       │
│                                                                         │
│  [WinTUN + Split-Tunnel Router]                                         │
│   ├─ Phase 1-Beta: sing-box.exe (chỉ làm TUN/DNS/Zalo/VoIP rules)       │
│   │    proxy-out ──(127.0.0.1:bulk)──┐                                  │
│   │    voip-out  ──(127.0.0.1:voip)──┤                                  │
│   └─ Phase 2 (tùy chọn): wintun trực tiếp cho RouteMode::All            │
│                                      ▼                                  │
│  ┌─────────────────────── MX1 Engine (TỰ VIẾT, ~5k LOC) ─────────────┐  │
│  │ mx-session: Flow Mux, QoS (Lane 0 VoIP > Bulk), 512KB Replay Ring │  │
│  │ mx-fec:     Selective RS(3,1)/RS(4,2) chỉ cho Lane 0 VoIP         │  │
│  │ mx-crypto:  Noise-IKpsk2 + ML-KEM-768, 2-min Epoch Ratchet        │  │
│  │ mx-wire:    Frame 16B header, 4096-bit anti-replay, Padding       │  │
│  └───────────────┬───────────────────────────────────┬───────────────┘  │
│                  │ Carrier U (Primary)               │ Carrier T (Fail) │
│  ┌───────────────▼────────────────┐   ┌──────────────▼───────────────┐  │
│  │ THƯ VIỆN ĐÃ KIỂM CHỨNG:        │   │ THƯ VIỆN ĐÃ KIỂM CHỨNG:      │  │
│  │ quinn 0.11 (QUIC, BBR, DPLPMTUD│   │ tokio-rustls 0.26 + h2 0.4   │  │
│  │ RFC 9221 Datagrams, GSO/GRO)   │   │ (TLS 1.3 + HTTP/2 over TCP)  │  │
│  │ + rustls 0.23 + aws-lc-rs 1.12 │   │ + aws-lc-rs 1.12             │  │
│  └───────────────┬────────────────┘   └──────────────┬───────────────┘  │
└──────────────────┼───────────────────────────────────┼──────────────────┘
                   │ UDP/443 (HTTP/3 / QUIC)           │ TCP/443 (TLS 1.3)
                   ▼                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    mx-server (VPS Linux — Rust)                         │
│  UDP/443 Demux (Mode A: H3 | Mode B: 8B DCID Gate + UDP Decoy Relay)    │
│  TCP/443 Demux (Mode A: H2 | Mode B: ClientHello Peek + TCP Splice)     │
│  ├─ Active Prober / Unauth ──► Decoy Web thật (100% hợp lệ, cap 3x)     │
│  └─ Client thật            ──► MX1 Session Engine ──► Internet Egress   │
└─────────────────────────────────────────────────────────────────────────┘
```

- **Nhường cho thư viện:** Mã hóa nguyên thủy (AES-256-GCM, ChaCha20-Poly1305, HKDF-SHA256, X25519, **FIPS 203 ML-KEM-768** trong `aws-lc-rs`), state machine QUIC/BBR/DPLPMTUD (`quinn`), TLS 1.3 (`rustls`), HTTP/2 (`h2`), HTTP/3 (`h3`).
- **Tự viết (dễ audit, `#![forbid(unsafe_code)]` ở lõi):** Tầng phiên `mx-wire`, `mx-crypto`, `mx-fec`, `mx-session` (chuyển mạch UDP↔TCP không rớt kết nối, hàng đợi ưu tiên VoIP), bộ demuxer `mx-carrier` (chống active probing cho cả TCP và QUIC).

---

## 3. Đặc tả Wire Format & Giao thức cụ thể (MX1)

### 3.1 Khung gói tin tầng phiên (MX1 Frame)

Mọi gói MX1 được đóng gói **bên trong** carrier (QUIC `DATAGRAM` / QUIC stream trên UDP, hoặc khung HTTP/2 `DATA` trên TCP). Không dùng magic bytes cố định dạng plaintext để tránh chuỗi nhận diện tĩnh.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Ver(4)|Type(4)|   Flags (8)   |         KeyEpoch (16)         |  Bytes 0..4  (AAD)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         FlowID (32)                           |  Bytes 4..8  (AAD)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      PacketSeq (48-bit BE)                    |  Bytes 8..14 (AAD + Nonce)
+                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |       PayloadLen (16)         |  Bytes 14..16 (AAD)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~             Ciphertext (PayloadLen bytes, đã mã AEAD)         ~  Bytes 16..(16+N)
~   [Plaintext | optional FEC_HDR(4B) | optional Pad + PadLen2B]~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    AEAD Auth Tag (128-bit)                    |  16 bytes cuối
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Chi tiết từng trường (Tổng overhead cố định MX1 = 16 B header + 16 B tag = 32 B):**

| Trường | Kích thước | Giá trị & Quy tắc |
|---|---:|---|
| `Ver` | 4 bit | `0x1` (MX1). Phiên bản khác bị từ chối tức thì (chống downgrade). |
| `Type` | 4 bit | `0x0` `HS_INIT`, `0x1` `HS_RESP`, `0x2` `STREAM_OPEN`, `0x3` `STREAM_DATA`, `0x4` `STREAM_FIN_RST`, `0x5` `DGRAM_DATA`, `0x6` `FEC_PARITY`, `0x7` `SESSION_ACK`, `0x8` `ATTACH_REQ`/`ATTACH_OK`, `0x9` `REKEY_CTRL`, `0xA` `PING_PONG`, `0xB` `CLOSE`. |
| `Flags` | 8 bit | `0x01`=`PADDED` (2 byte cuối plaintext là `pad_len: u16 LE`), `0x02`=`PRIORITY_VOIP` (Lane 0), `0x04`=`FEC_MEMBER` (4 byte đầu plaintext là `group_id: u16, idx: u8, k: u8`). Bit 3..7 bắt buộc `= 0`. **Không phụ thuộc carrier** nên gói replay từ UDP sang TCP không cần mã hóa lại. |
| `KeyEpoch` | 16 bit | Thế hệ khóa hiện tại (`0..65535`). Cho phép giải mã truy cập ngẫu nhiên khi gói đến lệch thứ tự lúc xoay khóa. |
| `FlowID` | 32 bit | `0` = điều khiển phiên; lẻ = luồng client mở; chẵn = luồng server mở. |
| `PacketSeq` | 48 bit | Bộ đếm đơn điệu tăng theo từng chiều trong mỗi `KeyEpoch` (tối đa $2^{48}-1$; cưỡng bức rekey ở $2^{24}$ gói). |
| `PayloadLen` | 16 bit | Độ dài ciphertext (0..16384 cho stream; ≤ PMTU cho datagram). Dùng làm biên frame trên Carrier T (TCP). |
| `AEAD Tag` | 128 bit | Tag xác thực AES-256-GCM (mặc định khi có AES-NI/ARMv8-AES) hoặc ChaCha20-Poly1305 (Win10 CPU cũ không có AES-NI). |

### 3.2 Ngân sách MTU (1500 B và 1280 B)

| Lớp đóng gói (Carrier U — QUIC Datagram) | Ethernet IPv4 (MTU 1500) | IPv6 / Mobile tối thiểu (MTU 1280) |
|---|---:|---:|
| Outer IP header | 20 B | 40 B |
| Outer UDP header | 8 B | 8 B |
| QUIC Short Header (1 B flags + 8 B DCID + 4 B PN max) | 13 B | 13 B |
| QUIC 1-RTT AEAD Tag | 16 B | 16 B |
| QUIC `DATAGRAM` frame header (type + varint len) | 3 B | 3 B |
| **Dung lượng tối đa QUIC cấp cho MX1** | **1440 B** | **1200 B** |
| MX1 Header + AEAD Tag | 32 B | 32 B |
| MX1 Inner Overhead tối đa (`FEC_HDR` 4 B + `PadLen` 2 B) | 6 B | 6 B |
| **Payload ứng dụng tối đa không phân mảnh** | **1402 B** | **1162 B** |
| **Inner TUN MTU cấu hình mặc định (dư 42–62 B cho PPPoE/CGNAT)** | **1280 B** (an toàn toàn cục) | **1120 B** (tự hạ nếu DPLPMTUD < 1200) |

- `quinn` chạy DPLPMTUD (RFC 8899) từ `initial_mtu = 1200`, thăm dò tăng dần lên tối đa `1452` (IPv4) / `1432` (IPv6).
- Inner TCP MSS được kẹp động: `MSS = min(tun_mtu - 40, quic_max_datagram - 38 - 40)`.

### 3.3 Chống trùng Nonce, Chống Replay và Chống Amplification

1. **Chống trùng Nonce (96-bit AEAD Nonce):**
   ```
   nonce[0..12] = [dir(1B) | 0x00(1B) | KeyEpoch(2B BE) | PacketSeq(6B BE) | 0x0000(2B)]
                  XOR epoch_iv[0..12]
   ```
   - `dir = 0x00` (Client→Server), `0x01` (Server→Client). Mỗi chiều có khóa + `epoch_iv` riêng.
   - `PacketSeq` tăng nguyên tử (`AtomicU64::fetch_add(1)`), tuyệt đối không tái sử dụng khi chuyển mạch UDP↔TCP (gói trong ring buffer được gửi lại nguyên trạng ciphertext cũ).
   - Cưỡng bức tăng `KeyEpoch` ở ngưỡng `1 GiB` hoặc `2^24` gói hoặc `120 giây` → xác suất trùng nonce bằng **0 tuyệt đối**.

2. **Chống Replay (3 tầng):**
   - *Tầng ngoài (Outer Gate):* Bộ đệm LRU/HashSet trượt **60 giây** lưu các `DCID` 8-byte (QUIC Mode B) hoặc `c_e_pk` 32-byte (TCP Mode B) đã thấy + kiểm tra dấu thời gian `±30s / ±60s`. Gói bị replay sẽ bị coi như chưa xác thực → chuyển thẳng sang decoy!
   - *Tầng bắt tay (Inner Handshake):* Cache trượt 120 giây lưu `c_e_pk` + kiểm tra `|now - ts| <= 60s`.
   - *Tầng dữ liệu (Data Frames):* Cửa sổ trượt **4096-bit** (`[u64; 64]`, 512 byte RAM/phiên, theo RFC 6479) cho mỗi `(dir, KeyEpoch)`. Gói trùng lặp (kể cả khi migration phát lại ring buffer) bị lọc bỏ trong `O(1)`.
   - *Tầng chuyển mạch (`ATTACH_REQ`):* Trường `attach_seq: u32` tăng đơn điệu theo phiên; mọi yêu cầu `attach_seq <= last_attach_seq` bị từ chối.

3. **Chống Amplification (tối đa ≤ 3×):**
   - Gói UDP khởi tạo (QUIC Initial) nhỏ hơn **1200 byte** (vi phạm RFC 9000 §14.1) bị **drop im lặng**, không phản hồi, không chuyển tiếp sang decoy.
   - Đường QUIC hợp lệ tuân thủ giới hạn **3×** tích hợp sẵn của `quinn` (RFC 9000 §8.1) trước khi xác thực địa chỉ IP client.
   - Đường UDP Decoy Relay (Mode B) duy trì bộ đếm `(rx_bytes, tx_bytes)` cho từng `(src_ip, src_port)` và **cắt cứng mọi gói trả về từ decoy** nếu `tx_bytes > 3 * rx_bytes` trước khi prober gửi đủ ≥ 2 gói hợp lệ.
   - Ở tầng phiên MX1: `HS_INIT` ≈ **1360 B**, `HS_RESP` ≈ **1220 B** → hệ số khuếch đại = **0,90×** (< 1×).

### 3.4 Handshake, Phân biệt Client thật vs Probe & Chống Active Probing (Cả TCP và QUIC)

**Sửa lỗi thiết kế của bản nháp MIRAGE-X gốc:** Bản nháp gốc đề xuất giấu khóa trong `Session ID` của TLS 1.3 trên QUIC. Điều này **vi phạm RFC 9001 §8.4** (QUIC bắt buộc `legacy_session_id` có độ dài 0 byte), khiến DPI dễ dàng phát hiện gói QUIC giả mạo. MX1 khắc phục triệt để bằng **2 chế độ carrier** (mặc định dùng Mode A; Mode B dùng cho VPS IP trần không gắn domain):

#### Chế độ A (Mặc định — Own-Domain HTTP/3 & HTTP/2)
- Mỗi node VPS có tên miền thật + chứng chỉ ACME (Let's Encrypt/ZeroSSL) thật, lắng nghe đồng thời **UDP/443 (QUIC/HTTP3)** và **TCP/443 (TLS 1.3/HTTP2)**.
- **Trước khi xác thực:** Client thật và máy quét (probe) đều hoàn tất bắt tay TLS 1.3 / QUIC tiêu chuẩn (ALPN `h3` hoặc `h2`, DCID 8 byte chuẩn Chrome).
- **Phân biệt Client vs Probe:** Client thật gửi HTTP/3 hoặc HTTP/2 `POST /v1/sync` (hoặc `CONNECT`) kèm header `Cookie: sid=<gate_token>` trong đó `gate_token = Base64Url(nonce_8 || ts_4 || HMAC_SHA256(node_gate_key, nonce_8 || ts_4 || path)[0..16])`, và body mang khung `HS_INIT`.
- **Phản hồi khi là Probe / Replay / Token sai:** Server đẩy yêu cầu đó sang handler web thật chạy cục bộ (site tĩnh / reverse proxy nội bộ), trả mã HTTP `200`/`404` kèm nội dung HTML/JSON hợp lệ trên **cả HTTP/2 (TCP) và HTTP/3 (QUIC)**.

#### Chế độ B (Borrowed-SNI / Reality — Khi domain bị chặn SNI hoặc VPS IP trần)
- **Phân biệt trên TCP/443 trước khi xác thực:**
  1. Server `peek()` bản tin TLS `ClientHello` đầu tiên (không tiêu thụ socket).
  2. Trích xuất `X25519` `c_e_pk` (32 B) trong extension `key_share` (hỗ trợ cả `0x001d` lẫn phần đuôi X25519 của `0x11ec` `X25519MLKEM768` giống Chrome 131+).
  3. Tính `auth_key = HKDF(X25519(S_x_sk, c_e_pk), "MX1-TCP-GATE" || sni)` và mở AEAD 32 byte trong **`ClientHello.random`** (RFC 8446 không quy định cấu trúc cho `ClientHello.random`; ciphertext AEAD bất khả phân biệt với 32 byte ngẫu nhiên). Kiểm tra `|now - ts| <= 60s` và `c_e_pk` chưa nằm trong replay cache 120s.
  4. **Nếu hợp lệ:** Server kết thúc TLS bằng chứng chỉ tổng hợp có **chiều dài record được đệm khớp 100% với chuỗi chứng chỉ thật của decoy** (cache từ decoy mỗi 6 giờ + TLS 1.3 record padding RFC 8446 §5.4 — bịt kín lỗ hổng certificate-length fingerprint của VLESS-Reality). Sau đó bước vào bắt tay MX1 bên trong.
  5. **Nếu là Probe / Replay / Rác:** Server thực hiện **raw bidirectional TCP splice** thẳng tới `decoy_host:443` mà không sửa một byte nào. Prober nhận đúng 100% chứng chỉ CA và trang web thật của decoy.
- **Phân biệt trên UDP/443 (QUIC) trước khi xác thực:**
  1. Bộ demuxer `AsyncUdpSocket` của server kiểm tra gói QUIC Initial Long Header (`byte[0] & 0xF0 == 0xC0`, `len >= 1200`).
  2. Trích xuất **8-byte DCID** (đúng bằng độ dài DCID 8 byte của Chrome, tuân thủ 100% RFC 9000/9001, `legacy_session_id` = 0 byte).
  3. Cấu trúc DCID 8 byte: `nonce[0..4] = [rand_24bit || ts_10s_bucket_8bit]`, `tag[4..8] = BLAKE3_keyed(node_gate_key, nonce || server_ip || port)[0..4]`.
  4. Kiểm tra trong **~100 ns** (không chạy X25519 → miễn nhiễm DoS cạn CPU!), kèm replay cache 60 giây. Xác suất trùng ngẫu nhiên của prober là $2^{-32} \approx 2,3 \times 10^{-10}$.
  5. **Nếu hợp lệ:** Chuyển nguyên gói UDP vào `quinn::Endpoint` (sau đó client vẫn bắt buộc phải qua bước xác thực đầy đủ Noise-IKpsk2 + ML-KEM-768; giới hạn mỗi IP tối đa 5 lần bắt tay lỗi/phút).
  6. **Nếu là Probe / Replay:** Chuyển tiếp nguyên gói UDP sang `decoy_host:443` qua UDP NAT Relay nội bộ (giới hạn 3× amplification, tối đa 2048 slot, idle timeout 15s). Prober hoàn tất bắt tay QUIC/HTTP3 thật 100% với decoy.

#### Thứ tự thông điệp Handshake Tầng Phiên MX1 (1-RTT, bên trong TLS/QUIC)

```
Client                                                              Server
  │  [Đã xong TLS 1.3 / QUIC; trích xuất tls_exporter_32 (RFC 8446 §7.5)]
  │                                                                   │
  │  Sinh ephemeral: (c_e_sk, c_e_pk) X25519                          │
  │                  (c_kem_dk, c_kem_ek) ML-KEM-768 (1184 B)         │
  │                                                                   │
  │ ─── HS_INIT (~1360 B): ─────────────────────────────────────────► │
  │     c_e_pk (32B) || c_kem_ek (1184B) ||                           │
  │     ct_id = AEAD(k_init, user_id|dev_hash|ts|caps) (64B) ||       │
  │     client_auth_tag = HMAC(k_auth, transcript_h3) (32B) || pad    │
  │                                                                   │
  │                                  Kiểm tra |now-ts|<=60s & replay  │
  │                                  Tra cứu user_psk theo user_id    │
  │                                  Xác minh client_auth_tag (CT)    │
  │                                  Sinh (s_e_sk, s_e_pk) X25519     │
  │                                  (kem_ss, kem_ct) = Encaps(c_kem) │
  │                                                                   │
  │ ◄── HS_RESP (~1220 B): ────────────────────────────────────────── │
  │     s_e_pk (32B) || kem_ct (1088B) ||                             │
  │     ct_resp = AEAD(k_resp, session_id[16]|srv_caps|rekey) || pad  │
  │                                                                   │
  │  kem_ss = Decaps(c_kem_dk, kem_ct); zeroize(c_kem_dk, c_e_sk)     │
  │  Suy diễn root_key_0, attach_key, khóa Epoch 0 (C2S & S2C)        │
  │ ◄═══════════════ Dữ liệu MX1 mã hóa hậu lượng tử ═══════════════► │
```

- **Những gì hiển thị ra mạng ngoài (Passive DPI thấy):** Chỉ thấy luồng QUIC/HTTP3 hoặc TLS 1.3/HTTP2 chuẩn (SNI, ALPN, độ dài gói). Không thấy `user_id`, không thấy `c_kem_ek`, không thấy `session_id`, không thấy tiêu đề MX1.
- **Những gì được mã hóa:** Toàn bộ `HS_INIT`/`HS_RESP` nằm trong tầng mã hóa TLS 1.3/QUIC; bên trong nó `user_id`, `device_hash`, `session_id` tiếp tục được mã hóa tầng 2 bằng Noise-IK + ML-KEM-768.

### 3.5 Lịch trình Khóa (Key Schedule) & Chính sách Xoay khóa (Rekey)

**KEX & Suy diễn khóa (HKDF-SHA256, `aws-lc-rs`):**
```text
h0            = SHA256("MX1-NOISE-IKPSK2-X25519-MLKEM768-AEAD256-v1")
ck0           = h0
h1            = SHA256(h0 || S_x_pk || tls_exporter_32)      // Ràng buộc kênh TLS/QUIC ngoài
h2            = SHA256(h1 || c_e_pk || c_kem_ek)
es            = X25519(c_e_sk, S_x_pk)
(ck1, k_init) = HKDF-Split(ck0, es)
h3            = SHA256(h2 || ct_id)
(ck2, k_auth) = HKDF-Split(ck1, user_psk)                    // Xác thực từng user/thiết bị
h4            = SHA256(h3 || client_auth_tag || s_e_pk || kem_ct)
ee            = X25519(s_e_sk, c_e_pk)
(ck3, _)      = HKDF-Split(ck2, ee)                          // Forward Secrecy cổ điển
(ck4, k_resp) = HKDF-Split(ck3, kem_ss)                      // Forward Secrecy hậu lượng tử
h5            = SHA256(h4 || ct_resp)

root_key_0    = HKDF-Expand(ck4, "mx1-root"   || h5, 32)
attach_key    = HKDF-Expand(ck4, "mx1-attach" || h5, 32)     // Xác thực chuyển mạch UDP<->TCP
(k_c2s_0, iv_c2s_0, k_s2c_0, iv_s2c_0) = DeriveEpoch(root_key_0, epoch=0)
```

**Chính sách Rekey & Truy cập ngẫu nhiên (Random-Access Key Update):**
- **Ngưỡng xoay khóa nhanh (Symmetric Ratchet):** Cưỡng bức xoay khi chạm **bất kỳ** ngưỡng nào: **120 giây** HOẶC **1 GiB** truyền tải HOẶC **$2^{24}$ gói**.
  - `root_key_{e+1} = HKDF-Expand(root_key_e, "mx1-ratchet" || u16_be(e+1), 32)`.
  - Mỗi gói mang trường `KeyEpoch (16-bit)` trong header AAD. Bên nhận duy trì vòng khóa 2 khe `[epoch_prev (TTL 15s), epoch_curr]`.
  - Khi thấy gói mang `KeyEpoch == epoch_curr + 1`, bên nhận suy diễn tạm khóa `e+1`, **chỉ chuyển trạng thái `epoch_curr` sau khi AEAD Tag mở hợp lệ** (chặn DoS giả mạo số epoch cao). Các gói UDP đến muộn của `epoch_prev` vẫn giải mã bình thường trong 15 giây rồi bị `zeroize()`.
- **Xoay khóa hậu lượng tử định kỳ (PQ-PCS):** Mỗi **30 phút** (15 epoch), client gửi khung `REKEY_CTRL` mang cặp `(c_e_pk', c_kem_ek')` mới để trộn `(ee', kem_ss')` vào `root_key`, đảm bảo Post-Compromise Security ngay cả khi phiên chạy liên tục nhiều ngày.

### 3.6 Chuyển mạch UDP ↔ TCP không rớt mạng (Seamless Carrier Migration)

| Hạng mục | Khi chuyển UDP ↔ TCP | Chi tiết kỹ thuật |
|---|---|---|
| **Được bảo toàn** | `session_id` (16B), `root_key`, `attach_key`, `KeyEpoch`, `PacketSeq`, toàn bộ `FlowID` (socket TCP/UDP đang mở trên VPS và máy khách), hàng đợi ưu tiên VoIP | Tầng phiên MX1 tách biệt khỏi carrier. Không đóng socket đích trên VPS, không gửi TCP RST về ứng dụng client. |
| **Phải dựng lại** | Kết nối carrier ngoài (`quinn::Connection` ↔ `tokio-rustls` + H2 stream), cửa sổ tắc nghẽn (BBR ↔ TCP CUBIC/BBR), ước lượng PMTU | Dựng mới trên socket song song trước khi cắt hoàn toàn. |
| **Cửa sổ đệm phát lại (Replay Ring Buffer)** | **512 KiB** (hoặc tối đa 256 khung `STREAM_DATA` / 3 giây dữ liệu chưa có `SESSION_ACK`) mỗi chiều | Khi chuyển carrier, hai bên trao đổi `last_rx_seq` qua `ATTACH_REQ`/`ATTACH_OK` và phát lại ngay các khung `seq > peer.last_rx_seq`. Khung trùng bị cửa sổ 4096-bit loại bỏ. |

**Ngưỡng kích hoạt & Chống Flapping:**
1. **Lúc khởi tạo kết nối (Happy Eyeballs):** Gửi QUIC Initial lúc `t = 0 ms`. Nếu chưa xong handshake lúc `t = 800 ms`, bắt đầu quay số TCP/443 song song. Carrier nào hoàn tất trước sẽ làm active carrier (tối đa failover khởi tạo **≤ 1,5 giây**).
2. **UDP → TCP giữa phiên:** Kích hoạt khi thỏa mãn **1 trong 3 điều kiện**:
   - *Blackhole:* Không nhận được gói/ACK nào trên UDP trong **2,5 giây** (khi có lưu lượng đi hoặc mất 2 `PING_PONG` liên tiếp chu kỳ 1s).
   - *ISP bóp nặng:* Mất gói trung bình trượt 5s **> 15%** kèm tỷ lệ FEC không cứu được **> 5%**, HOẶC băng thông sụt `< 100 kbps` cùng RTT tăng `> 3× baseline + 300 ms` liên tục trong **5 giây**.
   - *Lỗi transport QUIC:* Kết nối QUIC bị đóng/lỗi không thể khôi phục do CGNAT đổi port đột ngột.
   - Quy trình: Mở Carrier T (~150–350 ms) → gửi `ATTACH_REQ { session_id, attach_seq, epoch, last_rx_seq, HMAC(attach_key, ...) }` → nhận `ATTACH_OK` → phát lại Ring Buffer → đóng Carrier U cũ sau 2s. **Tổng thời gian chuyển mạch: ~350–600 ms** (dưới xa ngưỡng timeout 5–10s của VoIP và 15–30s của TCP).
3. **TCP → UDP quay lại (Background Shadow Probe + Hysteresis):**
   - **Lịch hồi chiêu (Cooldown Backoff):** Sau mỗi lần rơi sang TCP, chờ **30s → 60s → 180s → 600s** (tối đa 10 phút) mới thử thăm dò lại UDP. Chỉ reset về 30s nếu UDP chạy ổn định liên tục **≥ 5 phút** → triệt tiêu hoàn toàn hiện tượng flapping.
   - **Thăm dò ngầm không ảnh hưởng lưu lượng thật:** Client mở một Carrier U *bóng (shadow)* song song trong khi lưu lượng thật vẫn đi qua TCP.
   - **Điều kiện thăng cấp (đồng thời thỏa mãn trong 5 giây liên tiếp):** QUIC handshake `< 1200 ms`, 5/5 probe liên tiếp đạt loss `< 2%`, và `udp_rtt_p50 <= tcp_rtt_p50 + 30 ms`. Khi đạt, gửi `ATTACH_REQ` trên đường QUIC đã sẵn sàng (~0,5 RTT ≈ 60–100 ms), đồng thời nhân bản gói Lane 0 VoIP trên cả 2 đường trong 100 ms chuyển giao.

### 3.7 Chính sách Padding & Timing Jitter theo pha

| Pha lưu lượng | Chính sách Padding | Timing Jitter | Tương tác PMTU & Ngân sách băng thông |
|---|---|---|---|
| **1. Handshake** (10 gói đầu / 2s đầu) | Đệm ngẫu nhiên `U[32, 256]` B (cắt gọn theo PMTU) | `U[0, 15] ms` chỉ cho burst bắt tay ban đầu | < 2 KB/phiên; phá vỡ chữ ký kích thước cố định 1360 B / 1220 B của `HS_INIT`/`HS_RESP`. |
| **2. VoIP (`PRIORITY_VOIP`)** | Lượng tử hóa lên bội số 64 B + `U[0, 48]` B (tối đa +64 B) | **0 ms** (tuyệt đối không thêm jitter vào thoại!) | ~8–12% trên luồng 64 kbps (+6–8 kbps, không đáng kể); xóa chu kỳ kích thước cố định 172 B của RTP. |
| **3. Tương tác nhỏ** (< 400 B, không phải VoIP) | Đệm theo bậc `{256, 512, 768, 1024}` B (xác suất 0,5) hoặc `+U[16, 96]` B | `U[0, 4] ms` khi không có VoIP chạy cùng | ~5–8% trên lưu lượng nhẹ (DNS, chat, ACK). |
| **4. Bulk Transfer** (≥ 1000 B hoặc > 2 Mbps) | **0 B** cho gói gần đầy PMTU; gói đuôi burst làm tròn bội 128 B | **0 ms** (giữ nguyên độ chính xác pacing của BBR) | **< 1%** trên tải file/video. **Tổng ngân sách trung bình toàn phiên: 3–5%.** |
| **5. Idle / Keepalive** | Payload ngẫu nhiên `U[48, 192]` B | Chu kỳ ngẫu nhiên `U[18s, 27s]` (giữ NAT/CGNAT 30s mà không đều tăm tắp 25,0s) | < 0,1 kbps. |

**Quy tắc bất biến PMTU:** Mọi giá trị `pad_len` đều bị kẹp cứng `pad_len = min(target_pad, effective_pmtu - frame_base_len)`. Padding **không bao giờ** làm gói vượt PMTU hay gây phân mảnh IP.

### 3.8 Chính sách Selective FEC (Sửa lỗi chọn lọc)

- **Phạm vi áp dụng:** **CHỈ bật cho Lane 0 (`PRIORITY_VOIP`, datagram UDP ≤ 600 B)** trên **Carrier U (QUIC Unreliable Datagrams)**. Tuyệt đối **TẮT** cho lưu lượng TCP bulk (tránh khuếch đại tắc nghẽn) và tự động **TẮT** khi đang chạy trên Carrier T (TCP đã có cơ chế truyền lại).
- **Tương tác với Retransmit:** Vì Lane 0 đi qua **QUIC `DATAGRAM` không tin cậy (RFC 9221)**, tầng QUIC **không bao giờ retransmit** các gói này → **không xảy ra xung đột hay gửi trùng giữa FEC và Retransmit**.
- **Ngưỡng bật/tắt (Hysteresis chống giật):**

| Mức FEC | Mã sửa lỗi | Điều kiện nâng mức | Điều kiện hạ mức | Overhead thoại (64 kbps) | Độ trễ khôi phục tối đa (RTP 20ms) |
|---|---|---|---|---:|---:|
| **Level 0 (Tắt)** | Không | Mặc định | Mất gói EWMA 5s `< 0,8%` trong 15s | 0% | — |
| **Level 1 (XOR)** | **RS(3, 1)** (1 gói parity cho mỗi 3 gói data) | Loss `≥ 2,0%` liên tục 3s | Loss `< 0,8%` liên tục 15s | +33% (+21 kbps) | ≤ 40 ms (nằm gọn trong jitter buffer 80–120 ms) |
| **Level 2 (Burst)** | **RS(4, 2)** (2 gói parity GF($2^8$) cho mỗi 4 gói data) | Loss `≥ 6,0%` HOẶC ≥ 2 sự kiện rớt liền kề trong 10s | Loss `< 4,0%` liên tục 15s | +50% (+32 kbps) | ≤ 60 ms (cứu được rớt 2 gói liên tiếp) |

---

## 4. Tự phản biện bảo mật (Self Red-Team): 11 Lớp tấn công & Biện pháp chặn

| # | Lớp tấn công | Kịch bản tấn công cụ thể vào MX1 | Cách MX1 chặn & Giới hạn trung thực |
|---|---|---|---|
| 1 | **DPI thống kê / ML Traffic Analysis** | Phân loại theo phân bố kích thước gói, nhịp gửi, JA3/JA4, chiều dài chuỗi chứng chỉ TLS, độ dài DCID QUIC. | Mode A dùng HTTP/3 & HTTP/2 thật trên domain thật; Mode B dùng DCID 8 B đúng chuẩn Chrome + đệm chiều dài cert khớp decoy thật + padding theo pha + keepalive ngẫu nhiên + BBR êm ái. *Giới hạn:* Một luồng dài 12 giờ nối tới 1 IP VPS vẫn có thể bị ML nhận dạng ở mức flow → giảm thiểu bằng xoay vòng kết nối khi idle (2–4h) và nhiều node/domain. |
| 2 | **Active Probing (TCP & QUIC)** | Tường lửa chủ động gửi HTTP/1.1, HTTP/2, HTTP/3, TLS lỗi, QUIC rác tới cổng 443 VPS để kiểm tra phản hồi. | Mode A trả trang web thật trên cả TCP/443 và UDP/443. Mode B chuyển tiếp nguyên trạng TCP/UDP chưa xác thực tới `decoy:443` thật. Mọi gói sai khóa, sai định dạng hay replay đều rơi về decoy — không bao giờ trả lỗi riêng của VPN. |
| 3 | **Replay Attacks** | Bắt gói `ClientHello`, QUIC Initial, `HS_INIT`, gói dữ liệu hoặc `ATTACH_REQ` rồi phát lại. | 4 lớp chống replay độc lập: Cache 60s cho 8-byte DCID; Cache 120s cho `c_e_pk` + timestamp `±60s`; cửa sổ trượt 4096-bit cho từng `(dir, KeyEpoch)`; `attach_seq` đơn điệu cho migration. Gói replay tầng ngoài rơi thẳng sang decoy. |
| 4 | **Reflection / Amplification** | Giả mạo IP nạn nhân gửi gói UDP nhỏ (40 B) tới cổng 443 VPS để khuếch đại lưu lượng. | Drop im lặng mọi gói QUIC Initial `< 1200 B`; giới hạn cứng **3×** trên cả `quinn` lẫn UDP Decoy Relay; giới hạn tối đa 2048 slot relay và rate-limit theo `/24`; `HS_RESP/HS_INIT = 0,90×`. |
| 5 | **Cross-Protocol Attacks** | Ghép nối (splice) một phiên TLS/QUIC từ dịch vụ khác hoặc tái dùng bản tin TCP trên UDP. | Trích xuất `tls_exporter("EXPORTER-MX1-BINDING", 32)` (RFC 8446 §7.5) và `domain_separator` trộn vào transcript `h1` của Noise-IK. Khác phiên TLS/QUIC ngoài → bắt tay trong thất bại tức thì. |
| 6 | **Downgrade Attacks** | Chặn UDP để ép xuống TCP, hoặc sửa gói để ép bỏ ML-KEM / hạ thuật toán mã hóa. | Ép xuống TCP chỉ ảnh hưởng tối ưu độ trễ, **không hạ cấp bảo mật** vì tầng MX1 giữ nguyên Noise-IKpsk2 + ML-KEM-768 + AEAD-256. Không tồn tại chế độ "tắt PQ" hay cipher yếu; `Ver` và `caps` được xác thực trong transcript `h2/h4`. |
| 7 | **Traffic Correlation (End-to-End)** | Đối thủ toàn cầu giám sát đồng thời ISP đầu người dùng và đầu ra VPS để khớp thời gian/lưu lượng. | *Thừa nhận trung thực:* Mọi VPN 1 chặng (WireGuard, VLESS, Hysteria2, MX1) đều không chống tuyệt đối được tương quan toàn cầu đối với thoại thời gian thực (< 120 ms). MX1 giảm thiểu một phần nhờ trộn lưu lượng nhiều user chung 1 IP VPS + lượng tử hóa kích thước gói VoIP. |
| 8 | **Lộ khóa phía Server (`S_x_sk`)** | Kẻ tấn công chiếm quyền VPS, đọc khóa tĩnh `S_x_sk` và `node_gate_key`, hoặc đã ghi sẵn lưu lượng quá khứ (HNDL). | **Lưu lượng quá khứ an toàn tuyệt đối** nhờ khóa phiên tạm thời `ee` (X25519) + `kem_ss` (ML-KEM-768) + ratchet 2 phút + zeroize sau 15s. **Phiên đang chạy** tự phục hồi sau tối đa 30 phút (PQ-PCS). **Chặn giả mạo tương lai:** Ops xoay khóa node trên `account-server` → bump `nodesVersion` → client đồng bộ lại trong 15s heartbeat (`manager.rs:1129`). |
| 9 | **Phân tích nhị phân Client (Binary RE)** | Dịch ngược `292vpn-svc.exe` hoặc `292vpn-ui.exe` để tìm khóa cứng (hardcoded keys). | **Không có bất kỳ khóa mật mã, `node_gate_key`, `S_x_pk` hay `user_psk` nào trong binary.** Toàn bộ được cấp động qua `/api/vpn/configs/issue`, lưu mã hóa bằng **DPAPI LocalMachine** kèm ACL chỉ cấp quyền `SYSTEM` (`%ProgramData%\292VPN\state.json`). Lộ `user_psk` của 1 máy chỉ ảnh hưởng máy đó và bị VPS cắt trong ≤ 15s khi admin thu hồi. |
| 10 | **Side-Channel thời gian (Timing)** | (a) Đo sai biệt thời gian so sánh MAC; (b) Đo chênh lệch RTT giữa xử lý cục bộ (client thật) và chuyển tiếp sang decoy (probe). | (a) Mọi phép so sánh khóa/tag dùng `subtle::ConstantTimeEq` và mã assembly hằng-thời-gian của `aws-lc-rs`. (b) Mode A phục vụ web decoy ngay trên localhost VPS (< 1 ms, không chênh lệch RTT); Mode B bắt buộc chọn decoy đặt tại PoP cùng khu vực/metro (< 2 ms từ VPS). |
| 11 | **Tấn công vào chính kênh Fallback** | (a) Lợi dụng UDP/TCP Decoy Relay biến VPS thành proxy mở tấn công decoy; (b) Cố tình tạo nhiễu UDP để ép client đập qua lại UDP↔TCP (flapping DoS). | (a) Relay chỉ kết nối tới **duy nhất 1 địa chỉ `decoy_addr:443` cố định**, giới hạn tổng băng thông decoy ≤ 10 Mbps, tối đa 2048 slot, rate-limit theo `/24`. (b) Gói UDP giả mạo bị QUIC AEAD loại bỏ (không tính vào tỷ lệ mất gói); lịch cooldown hàm mũ (`30s→60s→180s→600s`) + shadow probe 5s triệt tiêu hoàn toàn flapping. |

---

## 5. Thiết kế phần mềm Rust (`E:\Python\292VPN-X`)

### 5.1 Cây Cargo Workspace & Quan hệ với `292VPN-Rust`

```text
E:\Python\292VPN-X\
├─ Cargo.toml                     (workspace, edition = 2021, rust-version = "1.85")
├─ docs/
│  └─ blue-team.md                (tài liệu này)
├─ crates/
│  ├─ mx-wire/        [MỚI]       Khung MX1, varint, 4096-bit replay window, tính PMTU (#![forbid(unsafe_code)])
│  ├─ mx-crypto/      [MỚI]       Noise-IKpsk2 + ML-KEM-768, HKDF, epoch ring, zeroize (#![forbid(unsafe_code)])
│  ├─ mx-fec/         [MỚI]       RS(3,1) XOR & RS(4,2) GF(2^8) thuần Rust cho Lane 0 VoIP (#![forbid(unsafe_code)])
│  ├─ mx-session/     [MỚI]       State machine phiên, Flow Mux, Priority QoS, 512KB Ring, Padding/Jitter, Carrier Manager
│  ├─ mx-carrier/     [MỚI]       Carrier U (quinn + H3 + 8B DCID gate + UDP relay) & Carrier T (rustls + H2 + Reality peek)
│  ├─ mx-client/      [MỚI]       Runtime nhúng trong 292vpn-svc: dual local SOCKS5 (bulk + voip) + stats trực tiếp
│  ├─ mx-server/      [MỚI]       Binary VPS Linux (`mx-server`), đồng bộ user_psk từ account-server, decoy proxy, Prometheus
│  │
│  ├─ vpn-proto/      [MỞ RỘNG]   Từ 292VPN-Rust: thêm Protocol::MirageX, CarrierKind, FecLevel trong Snapshot/Stats
│  ├─ vpn-core/       [MỞ RỘNG]   Từ 292VPN-Rust: parser `mx://`, singbox builder phát 2 local SOCKS5 cho MirageX (giữ 34 golden test)
│  ├─ vpn-engine/     [MỞ RỘNG]   Từ 292VPN-Rust: thêm MirageXRunner song song SingBox & WireGuard
│  ├─ vpn-svc/        [MỞ RỘNG]   Từ 292VPN-Rust: nối MirageXRunner vào ConnectionManager & WFP PolicyInput
│  ├─ vpn-winsys/     [TÁI DÙNG]  Nguyên bản từ 292VPN-Rust: WFP kill-switch, DPAPI, Named Pipe OVERLAPPED, SCM, Power
│  ├─ vpn-api/        [TÁI DÙNG]  Nguyên bản từ 292VPN-Rust: /api/vpn/*, heartbeat, updater manifest
│  ├─ vpn-ui/         [MỞ RỘNG]   Slint 1.13.1 từ 292VPN-Rust: thêm badge "MX" và chỉ báo carrier `QUIC`/`TCP`
│  ├─ vpn-ctl/        [TÁI DÙNG]  CLI điều khiển & soak test
│  └─ xtask/          [TÁI DÙNG]  Build, ký Authenticode, đóng gói Inno Setup (giữ nguyên AppId cũ)
```

### 5.2 Lựa chọn Crate cụ thể & Lý do

| Thành phần | Crate & Version | Lý do chọn |
|---|---|---|
| Async runtime | `tokio = "1.43"` | Chuẩn công nghiệp, tương thích sẵn với `292VPN-Rust` (`rt-multi-thread`, `net`, `time`, `sync`, `io-util`). |
| QUIC & UDP GSO/GRO | `quinn = "0.11"`, `quinn-proto = "0.11"`, `quinn-udp = "0.5"` | Hỗ trợ sẵn RFC 9000/9001, **BBR**, **DPLPMTUD**, **RFC 9221 Datagrams**, `AsyncUdpSocket` để chèn bộ demuxer 8B DCID & UDP relay; `quinn-udp` có sẵn GSO/GRO trên Linux. |
| TLS 1.3 | `rustls = "0.23"`, `tokio-rustls = "0.26"` | Không `unsafe`, hỗ trợ `export_keying_material()` (RFC 8446 §7.5) để ràng buộc kênh và `ServerCertVerifier` tùy chỉnh. |
| Crypto lõi + PQ KEM | `aws-lc-rs = "1.12"` | **Một TCB duy nhất** (dựa trên AWS-LC/BoringSSL, có FIPS validation): cung cấp AES-256-GCM (AES-NI), ChaCha20-Poly1305 (AVX2), HKDF-SHA256, X25519 **và FIPS 203 ML-KEM-768** (`aws_lc_rs::kem::ML_KEM_768`). Nếu cần kiểm chứng thuần Rust không phụ thuộc C/CMake trong CI chéo, giữ `ml-kem = "0.2"` sau feature flag `pure-rust-kem`. |
| Gate MAC tốc độ cao | `blake3 = "1.5"` | Keyed MAC ~100 ns cho 8-byte DCID pre-gate (chống UDP flood CPU DoS). |
| HTTP/2 & HTTP/3 | `h2 = "0.4"`, `h3 = "0.0.6"`, `h3-quinn = "0.0.7"` | Đóng gói chuẩn HTTP/2 và HTTP/3 cho Mode A; cô lập sau trait `Carrier` để dễ nâng cấp khi `h3` lên `0.1`. |
| Bảo vệ bộ nhớ & hằng thời gian | `zeroize = "1.8"`, `subtle = "2.6"` | Xóa sạch khóa phiên/ephemeral trên drop và so sánh tag hằng thời gian. |
| Zero-copy buffer | `bytes = "1.9"` | Tái dùng buffer giữa Ring Buffer phát lại, Flow Mux và socket không sao chép thừa. |
| FEC (Lane 0 VoIP) | Tự viết trong `mx-fec` (~250 LOC GF($2^8$) tra bảng) | Với `k=3..4, m=1..2` và gói thoại ≤ 600 B, mã thuần Rust không `unsafe` chạy `< 500 ns`/gói, dễ audit hơn kéo phụ thuộc ngoài. |
| Metrics & Test | `prometheus-client = "0.22"`, `proptest = "1.5"`, `criterion = "0.5"` | Đo băng thông/loss/failover trên VPS, fuzzing parser/wire frame, benchmark throughput. |

### 5.3 Tích hợp với `sing-box`, WFP Kill-Switch và IPC v2

1. **Tích hợp `sing-box` (Phase 1-Beta) — Không phá vỡ 34 golden tests:**
   - Khi profile được chọn là `Profile::Url` với scheme `mx://`:
     - `292vpn-svc.exe` khởi chạy `mx-client` **ngay trong tiến trình service** (bind hai cổng loopback ngẫu nhiên chỉ `127.0.0.1`: `mx_bulk_port` và `mx_voip_port`, xác thực bằng token SOCKS5 nội bộ sinh theo từng phiên).
     - `vpn-core::singbox::build()` giữ nguyên **100% thứ tự rule** (sniff → hijack-dns → VoiceProbe → VoIP → private → Zalo/WhatsApp/MicroSIP split-tunnel) nhưng xuất:
       - `proxy-out` → `{ "type": "socks", "server": "127.0.0.1", "server_port": mx_bulk_port }` (ánh xạ vào **Lane 1 Bulk**).
       - `voip-out` → `{ "type": "socks", "server": "127.0.0.1", "server_port": mx_voip_port }` (ánh xạ vào **Lane 0 VoIP + Selective FEC**).
   - **Health Monitor cải tiến:** `MirageXRunner` đẩy sự kiện `rtt_ms`, `loss_pct`, `active_carrier (Quic|Tcp)`, `fec_level` trực tiếp qua kênh `mpsc` nội bộ mỗi 1 giây. **Không còn phải kill/restart `sing-box.exe` sau 18 giây** — mọi sự cố mạng được `mx-client` tự chuyển mạch UDP↔TCP trong < 600 ms ngay bên dưới `sing-box`!
2. **Tích hợp WFP Kill-Switch (`crates/winsys/src/wfp.rs`):**
   - `PolicyInput::app_paths` đã cho phép `292vpn-svc.exe` (AppId) và `PolicyInput::engine_servers` bổ sung cặp `(mx_server_ip, 443)` cho cả TCP và UDP (sửa `endpoint_rule` hoặc cho phép không giới hạn proto TCP/UDP tới `(ip, 443)` — hiện `endpoint_rule` ở `wfp.rs:830` đã lọc theo IP + RemotePort 443 cho mọi proto!).
   - Loopback `127.0.0.1` giữa `sing-box.exe` và `292vpn-svc.exe` đã được `permit: loopback v4/flag` ở `wfp.rs:719-726` cho phép sẵn → **không cần thêm ngoại lệ rủi ro nào cho WFP!**
3. **Tích hợp IPC v2 & Tương thích ngược nâng cấp 1.5.x / 2.0:**
   - Không đổi `PROTOCOL_VERSION` nếu chỉ thêm field tùy chọn `#[serde(default)]` (`carrier: Option<CarrierKind>`, `fec_level: u8`) vào `Snapshot` và `Stats`.
   - Quá trình nâng cấp từ 1.5.9 / 2.0.0 giữ nguyên `managed_device_id` → `device_uid`, DPAPI migration, Inno AppId `{E6F01103-9A10-4A00-8F39-FA4AE1742ED1}` và tên service `292VPNService`.

### 5.4 Cơ chế Cấu hình & Provisioning (`mx://`)

**Định dạng Share-link MX1:**
```text
mx://<user_id_hex32>:<user_psk_b64url>@<host>:443
  ?mode=domain                 # domain (mặc định) | reality
  &sni=edge-sg01.example.net   # domain thật (mode=domain) hoặc decoy SNI (mode=reality)
  &spk=<server_x25519_pk_b64u> # 32-byte static pubkey của VPS
  &gk=<node_gate_key_b64u>     # 32-byte pre-gate key
  &path=/v1/sync               # đường dẫn HTTP/2+3 (mode=domain)
  &fec=auto                    # auto | off
  &mtu=1280                    # 1120..1400
  #SG-01-MX1
```

**Luồng cấp phát trên Server (`account-server` ↔ `mx-server`):**
1. `account-server` giữ nguyên endpoint `POST /api/vpn/configs/issue { node_id }`. Khi `User-Agent` là bản `292VPN-Rust/2.2+` và node có gắn tag `mx1`, server cấp chuỗi `mx://...` chứa `(user_id, user_psk)` sinh riêng cho thiết bị đó (lưu hash/encrypted trong SQLite). Bản client cũ 1.5.9/2.0.0 vẫn nhận `vless://`/`hysteria2://` như cũ.
2. `mx-server` đồng bộ danh sách `(user_id -> user_psk, status)` từ `account-server` qua kênh nội bộ HTTPS/mTLS mỗi 15 giây (hoặc webhook tức thì khi admin bấm Lock/ForceLogout) và giữ trong `Arc<RwLock<HashMap<[u8; 16], UserCred>>>` trên RAM. Khi một thiết bị bị thu hồi, `mx-server` đóng ngay mọi phiên có `user_id` tương ứng trong `< 15 giây`.

---

## 6. Lộ trình triển khai & Tiêu chí nghiệm thu

### 6.1 Các mốc bàn giao (M0..M5 — Tổng ~16 tuần cho 1–2 dev Rust)

| Mốc | Thời gian | Sản phẩm chạy được | Tiêu chí thoát (Exit Criteria) |
|---|---|---|---|
| **M0: Lõi Wire, Crypto & FEC** | Tuần 1–2 | Workspace `292VPN-X`, crate `mx-wire`, `mx-crypto`, `mx-fec` | 100% test vector Noise-IKpsk2+ML-KEM-768 khớp; `proptest` 100k case không panic; benchmark AEAD ≥ 1,5 GB/s/core; RS(3,1)/RS(4,2) khôi phục 100% loss 1–2 gói. |
| **M1: Session Engine & Dual Carriers** | Tuần 3–5 | `mx-session`, `mx-carrier`, `mx-server` MVP (Mode A: H3/QUIC + H2/TLS) | Chuyển mạch UDP↔TCP không rớt kết nối `iperf3` TCP & UDP giả lập; Active Prober (`curl --http2`, `curl --http3`) nhận trang web decoy thật 100%; xác minh 3× amplification cap. |
| **M2: Tích hợp Client Windows** | Tuần 6–8 | `mx-client` nhúng trong `292vpn-svc.exe` + cầu nối `sing-box` + UI badge | Kết nối thành công `mx://` trên cả 3 chế độ routing (`All`, `SelectedOnly`, `BypassSelected`); 34/34 golden tests pass; WFP kill-switch không rò 1 gói nào khi kill/rút mạng. |
| **M3: Stealth Mode B & Provisioning** | Tuần 9–11 | Reality-TCP + 8B DCID QUIC Gate, Padding/Jitter, đồng bộ `account-server`, Prometheus | `curl --http3` / TLS prober tới node Mode B nhận chứng chỉ thật của decoy; độ dài cert synthetic khớp decoy ±0 B; admin revoke user cắt phiên trong ≤ 15s; fuzzing 24h không crash. |
| **M4: Lab Stress (`tc netem`) & Soak** | Tuần 12–14 | Bộ test tự động mô phỏng mạng UAE/VN trên Linux VM + Hyper-V Win10/Win11 | Pass toàn bộ bảng KPI mục 6.2; `xtask soak 100` (100 vòng connect/disconnect + 50 vòng ép UDP↔TCP failover) không rò RAM (> 1,5× baseline) hay process mồ côi. |
| **M5: UAE/VN Field Beta** | Tuần 15–16 | Installer Inno Setup 2.2.0-beta triển khai trên 15–20 máy thật (có Win10 cũ & nhóm UAE) | Cài đè lên 1.5.9/2.0.0 giữ nguyên `device_uid` & license 100%; VoiceProbe đối chứng đạt loss và p99 tốt hơn hoặc bằng VLESS/Hysteria2; 0 lỗi rớt cuộc gọi khi đổi mạng chặn UDP. |

### 6.2 Bảng KPI Nghiệm thu ("Đo bằng gì, ngưỡng đạt bao nhiêu")

| Chỉ số | Công cụ & Điều kiện đo | Ngưỡng đạt bắt buộc (Beta) |
|---|---|---|
| **Throughput đơn luồng (LAN / VPS 1 Gbps)** | `iperf3 -P 4` qua đường hầm MX1 (QUIC, 0% loss) | ≥ **350 Mbps** trên 1 vCPU VPS (≥ 80% đường truyền gốc 100–300 Mbps của user) |
| **Overhead độ trễ (p50 / p99 RTT)** | `VoiceProbe` + `ping` so với đường truyền gốc (0% loss) | `p50_overhead` ≤ **+4 ms**; `p99_overhead` ≤ **+15 ms** |
| **Chất lượng thoại ở mạng mất gói 5%** | `tc netem loss 5% delay 60ms 10ms` + `VoiceProbe` (RTP 20ms, FEC auto) | Effective voice loss sau FEC ≤ **0,5%**; late packet (> 150ms) ≤ **1,0%** |
| **Thời gian Failover UDP → TCP giữa phiên** | `iptables -A INPUT -p udp --dport 443 -j DROP` khi đang chạy TCP + RTP | Phát hiện + chuyển mạch ≤ **3,2 giây** (2,5s detect + ≤ 0,6s attach); **0 TCP RST**, cuộc gọi tự hồi phục không rớt |
| **Thời gian Failover lúc khởi tạo (UDP bị chặn sẵn)** | Chặn UDP/443 trước khi bấm Connect | Kết nối hoàn tất qua TCP trong ≤ **2,0 giây** |
| **Chống Flapping** | Chặn/mở UDP 443 liên tục mỗi 10s trong 5 phút | Số lần chuyển carrier ≤ **3 lần** trong 5 phút (cooldown bảo vệ) |
| **Bandwidth Overhead (Padding + MX1 + FEC tắt)** | Đo tổng byte outer / inner với hỗn hợp web + video + chat | ≤ **6%** tổng lưu lượng |
| **CPU & RAM Client (`292vpn-svc.exe`)** | Windows PerfMon tải 50 Mbps liên tục trên laptop Core i5 (Win10/11) | CPU ≤ **6%** (idle < 0,3%); RAM tăng thêm của `mx-client` ≤ **25 MB** |
| **Tiêu thụ Pin (Laptop không cắm sạc)** | `powercfg /batteryreport` gọi Zalo 1 giờ so với Hysteria2 2.0 | Tiêu thụ pin **thấp hơn Hysteria2 ≥ 15%** |
| **Kháng Active Probing** | Quét bằng `curl --http2`, `curl --http3`, `openssl s_client`, `nmap`, replay pcap | **100%** probe nhận phản hồi decoy thật, 0 phản hồi lỗi đặc thù MX1 |

### 6.3 Kế hoạch kiểm thử 4 tầng

1. **Unit & Property Tests (`cargo test`):**
   - Toàn bộ state machine `mx-wire`, `mx-crypto`, `mx-fec`, `mx-session` (mô phỏng carrier giả có độ trễ/mất gói/đảo thứ tự/cắt kết nối đột ngột).
   - `proptest` fuzzing parser `mx://`, bộ giải mã khung MX1, và bộ `peek()` ClientHello/QUIC Initial (đảm bảo 0 panic, 0 OOM với input bất kỳ).
2. **Integration & Network Emulation (`tc netem` trên Linux CI/Lab):**
   - Dựng 2 network namespace (`ns-client` ↔ `ns-router` ↔ `ns-server`) áp 5 kịch bản mạng xấu cố định:
     - *Kịch bản A (VN đứt cáp):* `delay 110ms 20ms loss 3% 25%` (correlated loss).
     - *Kịch bản B (UAE bóp UDP):* `tbf rate 150kbit` riêng trên UDP/443, TCP/443 thông thoáng → xác minh tự chuyển sang TCP.
     - *Kịch bản C (UAE chặn UDP đột ngột giữa cuộc gọi):* `iptables DROP` UDP/443 lúc `t = 30s`, mở lại lúc `t = 120s` → xác minh zero-drop và quay lại UDP sạch sau cooldown.
     - *Kịch bản D (CGNAT đổi port/IP):* Đổi IP nguồn client giữa phiên → xác minh QUIC Connection Migration giữ phiên sống.
     - *Kịch bản E (Active Probe & Replay):* Phát lại pcap bắt tay từ 5s và 120s trước → xác minh server đẩy sang decoy.
3. **Windows System Tests (Hyper-V Checkpoint Win10 1909 + Win11 24H2):**
   - Kiểm tra WFP kill-switch (kill service, restart BFE, reboot, `--wfp-purge`), nâng cấp tại chỗ từ 1.5.9 và 2.0.0, suspend/resume laptop (Modern Standby).
4. **Thử nghiệm thực địa UAE/VN (M5):**
   - 15–20 máy người dùng thật trên Etisalat/du (UAE) và Viettel/VNPT/FPT (VN), chạy `292VPN-VoiceProbe.exe` song song với cuộc gọi thật MicroSIP, Zalo, WhatsApp tối thiểu 7 ngày liên tục trước khi mở rộng toàn bộ user.

## 7. Ghi chú cho bản dựng 2.1: phần thực hiện khác thiết kế ở đâu

Phần này chỉ liệt kê những chỗ bản đang chạy **quyết khác** §3–§5, để người lấy
`blue-team.md` làm hợp đồng triển khai không đi tìm thứ đã bị thay.

### 7.1 Xác thực người dùng: PSK trong key schedule → bằng chứng node key

Thiết kế gốc (§3.5) tách `user_psk` vào key schedule bằng `HKDF-Split(ck1, user_psk)`,
tức khoá theo **từng thiết bị** và nằm trong tay `account-server`. Bản dựng hiện tại nhẹ
hơn một bậc:

* Một PSK cho cả node (`mx-server --node-key`), không phải một key mỗi user.
* Không nằm trong key schedule. `rustls`/`quinn` không hở móc external-PSK nào, và nhúng
  vào lối bắt tay là viết lại stack TLS — nên bằng chứng đi trong **record điều khiển đầu
  tiên của phiên** (`Control::Hello`, `crates/wire/src/hello.rs`):
  `proof = HMAC-SHA256(node_key, "MX1-HELLO-V1" ‖ session_id ‖ carrier ‖ attach_key)`.
* Proof buộc cả ba thứ: session id (chống mượn bằng chứng của phiên khác), carrier (không
  đổi QUIC lấy TCP được) và attach key của chính bắt tay ấy (chống replay sang kết nối mới).
  Nó đi *trong* phiên, nên đổi carrier vẫn giữ được — một bản ghi ngoài băng tần mà một
  datagram nào đó đánh rơi là đường hầm không mở lại được nữa.

Node từ chối thì **đóng carrier, không trả lời byte nào**: không `OpenErr`, không TLS alert,
không mã lỗi SOCKS5 riêng. Đó là điều kiện để "0 phản hồi đặc thù MX1" ở §6.2 có nghĩa; một
câu trả lời khác biệt chính là thứ máy quét cổng cần để phân loại "cổng này là node có khoá".

Xoay khoá theo thiết kế (§3.5) và thu hồi trong <15 giây (§5.4 mục 2) **chưa làm**: muốn thu
hồi một user phải đổi key cả node. Đánh đổi có chủ ý cho giai đoạn một node, và nó chỉ an
toàn chừng link chưa phát cho số lớn.

### 7.2 Open relay: đã đóng, và nó nằm ở hai chỗ

`tls.rs` dựng server với `with_no_client_auth()`, còn `mx-server` thì dial mọi đích client
gửi tới. Node đặt trên VPS vì thế dính hai lỗi cùng lúc: làm proxy cho người lạ, và làm
đường vào `169.254.169.254` cùng mạng nội bộ của chính cái VPS đó. §3.4 chỉ bàn chống active
probing, không nhắc gì tới lọc đích — phần này thiết kế gốc thiếu.

Bản dựng trả lời cả hai: `Control::Hello` quyết **ai được dùng**, `RelayPolicy`
(`crates/engine/src/policy.rs`) quyết **được dial tới đâu**. Chính sách nằm trong engine chứ
không phải trong `mx-server`, vì chỗ đặt socket ở engine; `mx-server` chỉ lắp nó lên. Chặn
loopback, link-local, `0.0.0.0/8`, CGNAT, ULA, multicast và địa chỉ không xác định — **trước
khi DNS chạy**, rồi kiểm lại từng địa chỉ DNS trả về, nên `169.254.169.254` không tới được
bằng cách trỏ một tên vào nó. Địa chỉ IPv4 cất trong dạng ánh xạ `::ffff:a.b.c.d` bị gấp về
phán quyết IPv4 (`::ffff:169.254.169.254` lọt qua mọi kiểm tra `is_loopback`/`is_link_local`
thô), còn dạng IPv4-tương-thích `::a.b.c.d` đã bỏ thì từ chối thẳng như `Unspecified` thay vì
đoán. `--allow-private` và
`--allow-loopback` là hai cách duy nhất nới, dành cho node đặt trong mạng nội bộ có chủ đích.

### 7.3 Kill-switch: đã bỏ, không phải chưa làm

§5.3 vẫn giữ WFP kill-switch. Bản 2.1 **không** đặt filter WFP: đường hầm mở qua SOCKS5
loopback và TUN của sing-box, nên chỗ đứng của nó là dọn các node `169.254.0.0/16` mà
1.5.x/2.0 để lại (`crates/winsys/src/purge.rs`, `292vpn-svc --purge-filters`). Đó là quyết định
của sản phẩm, không phải món nợ.

### 7.4 Các khác biệt còn lại

| Thiết kế | Bản dựng |
|---|---|
| `mx://<user_id>:<psk_b64url>@host:443` (§5.4) | `mirage://host:port?tcp=..&mode=..&cert=<b64 DER>&key=<64 hex>&name=..` |
| `mx-wire`, `mx-crypto`, `mx-fec`, `mx-carrier` (§5.1) | `mirage-wire/session/transport/mux/relay/socks5/engine` |
| FEC chọn lọc (§3.8) | SACK: bên nhận gọi tên record thiếu, bên gửi phát lại đúng cái đó (`Control::Sack`) |
| Decoy relay + cổng DCID 8 byte (§3.4) | chưa làm — M3 |
| `Arc<RwLock<HashMap<user_id, UserCred>>>` (§5.4) | chưa làm — node chỉ có một key |
