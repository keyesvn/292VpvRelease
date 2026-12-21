# Red team: MIRAGE-X và phương án triển khai Rust cho 292VPN

Phạm vi: đặc tả "Đặc tả & So sánh Giao thức MIRAGE-X" và các cách hiện thực nó trong 292VPN (client Windows Rust/Slint, daemon LocalSystem, WFP kill-switch, engine sing-box, server 3x-ui).
Ràng buộc cứng: không có eBPF/XDP trên Windows, không viết/ký driver, đội nhỏ, user ở UAE/VN dùng VoIP.

Kết luận tóm tắt: MIRAGE-X là một tập hợp nhãn marketing ghép từ ba giao thức đã có. Ba trong bốn trụ cột sai về giao thức hoặc không làm được trên Windows. Phần có giá trị thật nằm ở lớp điều phối (chọn transport, fallback, health), lớp này 292VPN đã có một nửa.

---

## Mức Chặn

### RT-01: "Zero-Drop Fallback" QUIC sang TLS/TCP bằng Connection Migration
- **Mức độ:** Chặn
- **Tuyên bố bị đập:** §2.1, §3.3: khi UDP bị chặn, kết nối "trượt êm sang TLS 1.3 over TCP nhờ Connection Migration, không gián đoạn phiên".
- **Vì sao sai:** QUIC Connection Migration (RFC 9000 §9) chỉ đổi 4-tuple (IP/port) của *cùng một* kết nối QUIC qua UDP, và cần path validation (PATH_CHALLENGE/PATH_RESPONSE) trên đường mới bằng UDP. Nếu UDP bị chặn thì không có đường mới để validate. QUIC không có cách chuyển sang TCP. "Trượt sang TCP" là: phát hiện lỗi, dựng kết nối TCP mới, bắt tay TLS mới, xác thực lại, rồi ghép lại các luồng ở tầng ứng dụng.
- **Cái gì mất, cái gì giữ:**
  - Mất: trạng thái congestion control, khoá phiên QUIC, mọi byte đang bay chưa được ACK, mọi luồng UDP bên trong (VoIP RTP), 4-tuple bên trong không đổi nhưng app phía trong vẫn thấy khoảng trống.
  - Giữ được *chỉ khi* tự làm thêm một lớp session ở trên transport: session-id riêng, số thứ tự từng stream, bộ đệm gửi lại phía client và server. Đó là giao thức thứ hai nằm trên QUIC/TLS, không phải tính năng của QUIC.
- **Bằng chứng/số liệu:**
  - Thời gian phát hiện: phân biệt "UDP bị chặn" với "mất gói tạm thời" cần ít nhất vài PTO. Với RTT 150 ms (VN→EU) hoặc 250 ms (UAE→EU), PTO ban đầu khoảng 3×RTT, back-off kép; thực tế 1.5–3 s trước khi dám kết luận. Cộng thêm TCP 3-way (1 RTT) + TLS 1.3 (1 RTT) + xác thực app (≥1 RTT): khoảng 2–4 s trống. Với RTP 20 ms/frame là 100–200 frame mất; MicroSIP/Zalo sẽ rớt hoặc tắt tiếng.
  - Bộ đệm gửi lại: để "không mất byte" ở 50 Mbps với cửa sổ phát hiện 3 s cần ~19 MB mỗi kết nối ở mỗi phía. Server có N user thì N×19 MB RAM cho tính năng hiếm khi dùng.
  - Sau khi về TCP, mọi TCP của người dùng chạy trong TCP: TCP-over-TCP, khi mất gói thì hai tầng retransmit chồng nhau, head-of-line blocking trên toàn bộ tunnel (một gói mất chặn mọi stream, kể cả VoIP).
- **Nếu vẫn làm:** Hoặc quảng cáo "zero-drop" mà thực tế rớt 2–4 s (vi phạm lời hứa với khách), hoặc tự viết lớp session có replay buffer, dedup, sắp thứ tự, đây chính là phần khó nhất và chưa ai audit. Cuộc gọi VoIP vẫn rớt, đúng loại sự cố 292VPN đã từng có với health-check.

### RT-02: "Giấu khoá xác thực trong Session ID của TLS 1.3" trong gói QUIC
- **Mức độ:** Chặn
- **Tuyên bố bị đập:** §3.1: "Client gửi gói HTTP/3 (QUIC) mang khoá xác thực giấu trong trường Session ID của TLS 1.3".
- **Vì sao sai:**
  - QUIC v1 (RFC 9001 §8.4): `legacy_session_id` trong ClientHello **phải** rỗng. Endpoint gửi giá trị khác rỗng là vi phạm; server QUIC chuẩn phải đóng với PROTOCOL_VIOLATION. Một ClientHello QUIC có session_id 32 byte là dấu hiệu nhận diện *duy nhất* trên Internet, ngược hẳn mục tiêu ẩn mình.
  - ClientHello trong QUIC nằm trong Initial packet, được mã hoá bằng khoá suy ra từ DCID công khai (RFC 9001 §5.2). Middlebox giải được dễ dàng (GFW đã làm việc này với SNI QUIC từ 2024). Nên "giấu" vào đó không giấu được với kiểm duyệt, mà chỉ làm lộ.
  - Phần thực sự quan sát được của QUIC là: version, DCID/SCID và độ dài của chúng, token, độ dài gói, padding Initial (≥1200 byte), thời điểm. Muốn nhúng auth thì chỉ có các chỗ này, và mỗi chỗ đều có giá trị phân phối "bình thường" mà implementation lạ sẽ lệch.
  - Trong TLS-over-TCP thì `legacy_session_id` 32 byte là bình thường (chế độ tương thích middlebox), và Reality dùng chính chỗ này. Nhưng nó chỉ hoạt động vì Reality chuyển tiếp nguyên byte tới đích thật khi xác thực thất bại; đích thật bỏ qua session_id. Đem nguyên ý sang QUIC thì không có "chỗ bình thường" tương đương.
- **Bằng chứng:** RFC 9001 §8.4 "A server SHOULD treat the receipt of a TLS ClientHello with a non-empty legacy_session_id field as a connection error of type PROTOCOL_VIOLATION". Phân tích QUIC SNI blocking của GFW (USENIX Security 2025, "Exposing and Circumventing SNI-based QUIC Censorship of the GFW").
- **Nếu vẫn làm:** Client bị nhận diện ngay từ gói đầu tiên bằng một luật DPI một dòng. Hoặc phải đổi sang nhúng auth vào DCID/token, nghĩa là thiết kế lại từ đầu phần bắt tay.

### RT-03: eBPF/XDP data plane và "tốc độ tiệm cận WireGuard"
- **Mức độ:** Chặn
- **Tuyên bố bị đập:** §2.4: data plane trên eBPF/XDP, tốc độ tiệm cận WireGuard; bảng 4.1: "Rất cao (eBPF/XDP)".
- **Vì sao không khả thi:**
  - Client là Windows. eBPF-for-Windows (Microsoft) chưa có XDP dùng được cho sản xuất, hook chủ yếu ở mức hạn chế và cần driver ký. 292VPN không ký driver. Không có data plane kernel trên client.
  - Server: XDP chỉ đẩy nhanh được việc nhận/chuyển gói; AEAD (ChaCha20-Poly1305/AES-GCM) trong eBPF bị verifier giới hạn (vòng lặp, kích thước chương trình, không có helper AEAD tổng quát). Không có dự án VPN sản xuất nào giải mã AEAD toàn bộ trong XDP. Đồng thời QUIC (TLS, ACK, congestion, retransmit) bắt buộc chạy userspace, nên XDP chỉ có thể là đường tắt cho gói đã giải mã sẵn, mâu thuẫn với "ẩn mình bằng QUIC".
  - Server 3x-ui chạy Xray trong userspace; đưa thêm chương trình XDP lên VPS thuê nghĩa là gắn vào NIC ảo (virtio), driver mode hạn chế, phải dùng generic XDP, mất gần hết lợi ích.
- **Bằng chứng/số liệu:** wireguard-go userspace khoảng 1–3 Gbps/core trước tối ưu GSO/GRO 2022–2023 (Tailscale đo khoảng 10 Gbps sau khi dùng UDP GSO/GRO trên Linux, không áp dụng nguyên cho Windows). Kernel WG trên Linux >10 Gbps. Trên Windows, wireguard-nt là driver kernel ký bởi WireGuard LLC; đây chính là thứ 292VPN không có. sing-box TUN + gVisor/system stack trên Windows thường đạt vài trăm Mbps tới khoảng 1 Gbps tuỳ CPU. Băng thông thật của user UAE/VN bị giới hạn bởi đường quốc tế (thường 20–200 Mbps), không phải CPU.
- **Nếu vẫn làm:** Tốn nhiều tháng cho phần không chạy trên client, không ảnh hưởng tới tốc độ người dùng cảm nhận, và thêm một bề mặt tấn công nhân trên VPS.

### RT-04: Polymorphic Reality trên QUIC/MASQUE
- **Mức độ:** Chặn
- **Tuyên bố bị đập:** §2.2 và §3.2: mượn danh tính TLS 1.3 của site lớn, probe bị chuyển thẳng tới site thật trên nền HTTP/3.
- **Vì sao sai:**
  - Reality hoạt động vì TCP là dòng byte: server đọc ClientHello, kiểm tra HMAC trong session_id, nếu sai thì nối socket và chuyển nguyên byte (kể cả ClientHello đã đọc) tới đích thật. Probe nhận đúng cert, đúng ServerHello của đích thật.
  - Với QUIC, server phải giải Initial (được), quyết định, rồi nếu là probe thì chuyển gói UDP tới đích thật. Nhưng đích thật trả lời về IP của server Mirage với CID do đích thật chọn; server phải làm NAT/proxy UDP có trạng thái cho mọi CID, kể cả retry token (gắn với IP nguồn: token do đích thật cấp cho IP của server Mirage, không phải IP của probe, nên validation địa chỉ có thể sai lệch quan sát được).
  - Đích thật phải chạy HTTP/3 tại đúng hostname, đúng ALPN `h3`, ổn định. Nhiều site lớn chỉ bật H3 trên CDN edge theo vùng và Alt-Svc; probe kết nối thẳng QUIC tới IP VPS (không phải IP CDN của site) là bất thường: IP của VPS không thuộc ASN của microsoft.com/apple.com. Bất thường này đã có với Reality TCP và chỉ chấp nhận được vì nhiều site không bị so ASN; với QUIC tập SNI dùng được nhỏ hơn hẳn.
  - Certificate Transparency: cert của đích thật hợp lệ, nhưng probe hoàn toàn có thể so IP phục vụ cert với DNS của site. Không có khác biệt so với Reality, nhưng đặc tả gọi là "không dấu vết" là thổi phồng.
  - ECH: khi site đích bật ECH, ClientHello thật của Chrome tới site có outer SNI là public name của nhà cung cấp; client Mirage gửi SNI trần thì lệch với hành vi trình duyệt thật.
  - Quyết định probe/real phải xảy ra *trước* khi có khoá phiên, chỉ dựa trên vài chục byte trong Initial. Mọi tín hiệu dùng để phân biệt đều là dữ liệu phát lại được: probe chụp Initial của client thật rồi replay. Reality TCP chống replay nhờ có X25519 tạm trong key_share + kiểm tra thời gian; bản QUIC phải làm lại toàn bộ cơ chế, chưa ai phân tích.
  - MASQUE (RFC 9298 CONNECT-UDP, RFC 9484 CONNECT-IP) giả định proxy có cert riêng và xác thực HTTP; ghép với "mượn cert người khác" nghĩa là client không kiểm tra cert, mất lợi ích chuẩn hoá của MASQUE.
- **Bằng chứng:** Xray-core không có Reality trên QUIC sau 3 năm dù cộng đồng yêu cầu; Hysteria2 dùng cert riêng + Salamander obfs thay vì mượn cert. Đó là dấu hiệu khó thật, không phải thiếu ý tưởng.
- **Nếu vẫn làm:** Đội nhỏ phải tự viết proxy QUIC có trạng thái trên server, cơ chế chống replay mới, và thiết kế chưa được phân tích sẽ bị phân biệt được bằng probe chủ động; lúc đó toàn bộ IP server bị chặn hàng loạt.

## Mức Cao

### RT-05: Dynamic Padding & Timing Jitter "xoá đặc trưng thống kê"
- **Mức độ:** Cao
- **Tuyên bố bị đập:** §2.2: padding ngẫu nhiên + jitter xoá đặc trưng packet size & timing; bảng 4.1: "Chống phân tích AI: Có"; §5: overhead 5-10%.
- **Vì sao sai:**
  - Ngân sách byte: QUIC trên IPv4 đường 1500 có payload khoảng 1500 − 20 (IP) − 8 (UDP) − ~25 (QUIC short header + AEAD tag 16) = ~1450 byte. Đường IPv6 tối thiểu 1280 cho payload ~1200. Bên trong có gói IP của người dùng (thường MTU 1500 nếu TUN đặt 1500). Muốn chứa gói 1500 bên trong + padding thì không vừa: hoặc giảm MTU TUN xuống ~1280–1350 (sing-box hiện thường đặt 9000 với gVisor hoặc 1500), hoặc phân mảnh (mỗi gói lớn thành 2 datagram, gấp đôi pps, gói thứ hai nhỏ lộ rõ phân phối).
  - Padding chỉ có chỗ trên gói nhỏ. Với tải bulk (gói đầy MTU) padding = 0; với VoIP (RTP 60–200 byte mỗi 20 ms) padding lên 1200 là tăng 6–20 lần băng thông của luồng đó. "5-10%" chỉ đúng với một phân phối tải mà đặc tả không nêu.
  - Jitter: thêm trễ ngẫu nhiên 5–30 ms vào VoIP thì jitter buffer của MicroSIP/WhatsApp phải nở ra, tăng trễ miệng-tai; với game thì đúng là phá hỏng.
  - Pin di động: radio di động tiêu thụ theo thời gian "bật", padding và gói giả kéo dài trạng thái RRC connected; jitter phá việc gom gói (batching). Số liệu điển hình: tail energy LTE vài trăm ms mỗi đợt.
  - Các tấn công thật không chỉ dùng độ dài gói: burst size/direction (cụm byte theo hướng), khoảng cách giữa các burst, tỉ lệ up/down, chu kỳ ACK, thời lượng flow, số flow đồng thời tới một IP, entropy byte đầu. Padding đều tay làm phẳng phân phối độ dài nhưng không thay đổi hình dạng burst (request nhỏ → response lớn) hay việc một IP duy nhất nhận 100% traffic của client hàng giờ. Paper website fingerprinting (Deep Fingerprinting, Sirinam et al. 2018) đạt >90% trên Tor có WTF-PAD; chỉ defense tốn băng thông >100% (Tamaraw, BuFLO) mới hạ đáng kể.
  - "Xoá đặc trưng" không kiểm chứng được: không có tập dữ liệu, mô hình đối thủ, chỉ số (TPR/FPR) nào được nêu. Ngược lại, padding *ngẫu nhiên đều* tự nó là đặc trưng: HTTP/3 thật có phân phối độ dài rất không đều (gói đầy MTU + ACK nhỏ).
- **Nếu vẫn làm:** Tốn băng thông server (chi phí VPS theo TB), làm hỏng VoIP, và không có cách đo thành công. Nên chỉ làm padding ở bắt tay (vài gói đầu) để phá dấu hiệu độ dài cố định; đó là thứ có giá trị đo được.

### RT-06: Tự viết Noise IK + ML-KEM, xoay khoá 2 phút
- **Mức độ:** Cao
- **Tuyên bố bị đập:** §2.4: Noise IK + ML-KEM, xoay khoá phiên mỗi 2 phút.
- **Vì sao không đáng:**
  - ML-KEM-768: public key 1184 byte, ciphertext 1088 byte. Trong bắt tay Noise qua UDP, gói đầu đã ~1.3 KB riêng phần KEM, vượt 1200 byte, phải phân mảnh hoặc tăng một RTT. CPU thì rẻ (keygen/encaps/decaps vài chục µs), vấn đề là kích thước và độ dài gói, đặc trưng dễ nhận diện.
  - Rekey 120 s: mỗi lần rekey là một cửa sổ mà mất gói bắt tay làm lệch epoch khoá; với mạng di động mất 2–5% (đúng kịch bản đặc tả nhắm tới) xác suất phải gửi lại tăng; khi đang roaming, rekey chồng lên migration. WireGuard chọn 120 s nhưng với gói bắt tay 148/92 byte, không phải >1 KB. TLS 1.3 / QUIC đã có KeyUpdate rẻ (không cần trao đổi KEM mới); forward secrecy theo thời gian ngắn mua được rất ít khi khoá server dài hạn vẫn là điểm yếu.
  - TLS 1.3 hybrid X25519MLKEM768 đã có trong rustls (mặc định từ 0.23.x với provider aws-lc-rs) và trong Go crypto/tls 1.24 (sing-box/Xray build bằng Go mới đã dùng được). Tức là có PQ cho cả hai đường TCP và QUIC mà không cần viết dòng crypto nào. Tự ghép Noise + KEM thêm rủi ro (sai thứ tự mix, KEM không bind vào transcript, nonce reuse khi rekey) mà không thêm bảo mật.
  - Thêm Noise *bên trong* QUIC/TLS là mã hoá hai lần: tốn CPU, tốn 16 byte tag mỗi gói, và nếu Noise ở ngoài thì gói không giống QUIC.
- **Nếu vẫn làm:** Một protocol crypto tự chế, đội nhỏ không có ai audit, để đổi lấy một tính năng đã có miễn phí.

### RT-07: Bọc quanh sing-box: những gì không làm được
- **Mức độ:** Cao
- **Tuyên bố bị đập:** Ngầm định trong toàn đặc tả rằng mọi trụ cột có thể chạy trên engine hiện tại.
- **Vì sao không:** 292VPN điều khiển sing-box qua file JSON (crates/core/src/singbox.rs) và Clash API (health.rs). Qua đó *không* thể:
  - Padding từng gói hoặc jitter: chỉ có các núm sẵn (Hysteria2 salamander obfs, VLESS flow xtls-rprx-vision có padding bắt tay của Vision, uTLS fingerprint, multiplex padding của sing-mux).
  - Điều khiển byte bắt tay: chỉ chọn uTLS fingerprint và Reality public_key/short_id/server_name.
  - Đổi transport giữa phiên: chỉ có outbound `urltest`/`selector`, chuyển áp dụng cho kết nối *mới*; kết nối cũ chết theo outbound cũ.
  - Congestion control: Hysteria2 có `up_mbps/down_mbps` (Brutal) hoặc để trống để dùng BBR; TUIC chọn cubic/new_reno/bbr. Không có BBRv3, không có FEC.
- **Hệ quả:** Phương án "bọc sing-box" chỉ làm được lớp điều phối. Mọi thứ ở lớp gói tin đòi fork sing-box (Go, nghĩa là duy trì một fork Go song song với codebase Rust) hoặc tự viết data plane.

### RT-08: Tự viết data plane bằng Rust: chi phí thật
- **Mức độ:** Cao
- **Ước lượng LOC (chỉ phần protocol, không UI):** quinn-proto ~30k LOC, rustls ~50k: tái sử dụng được. Phần tự viết: lớp session + fallback + replay buffer ~4–6k; server Reality-QUIC proxy có trạng thái ~3–5k; padding/FEC ~2–3k; TUN client (wintun + netstack: smoltcp hoặc tự viết) ~5–10k, hoặc dùng tun2proxy/ipstack; server mới song song 3x-ui (quản lý user, quota, tích hợp account-server Node) ~3–5k. Tổng 17–30k LOC mới, chưa tính test. Với 1–2 dev: 6–12 tháng tới bản beta, chưa tính hardening.
- **Bề mặt tấn công mới:** parser Initial/khung tự chế phía server (pre-auth, Internet-facing); nonce reuse khi rekey hoặc khi fallback mang state sang transport mới; replay của gói xác thực đầu; amplification UDP (server trả lời probe >3× byte nhận trước khi validate địa chỉ, vi phạm RFC 9000 §8.1 nếu tự proxy); state exhaustion (mỗi probe tạo một entry NAT/CID trên proxy; replay buffer 19 MB/phiên ở RT-01 là DoS sẵn có).
- **Nếu vẫn làm:** Rewrite hiện tại (rewrite-plan.md) bị kéo dài, trong khi giá trị cho user là bằng không cho tới khi xong toàn bộ.

### RT-09: Rủi ro Windows: AV/EDR và chữ ký
- **Mức độ:** Cao
- **Vấn đề:** Một binary Rust mới, chưa có danh tiếng, chạy LocalSystem, cài filter WFP, tạo adapter wintun, mở UDP 443 ra IP VPS (không phải CDN), traffic hình dạng bất thường (padding, jitter), tự cập nhật. Đây gần như đúng hồ sơ hành vi của RAT/proxy malware. Defender ML (cloud-delivered protection) và SmartScreen xếp theo danh tiếng chữ ký + hash; binary Rust strip, không chữ ký hoặc chữ ký OV mới sẽ bị cảnh báo/chặn ở vài nghìn lượt cài đầu. sing-box.exe đã có danh tiếng phần nào (đã bị nhiều AV gắn cờ PUA/HackTool tuỳ thời điểm, đây là rủi ro hiện tại, không phải mới).
- **Số liệu:** Chứng chỉ EV code signing khoảng 300–600 USD/năm, cần HSM/token; từ 2023 OV cũng phải lưu khoá trên HSM. EV không còn cho danh tiếng SmartScreen tức thì từ 2024 (Microsoft bỏ ưu tiên EV).
- **Nếu vẫn làm:** Mỗi lần đổi protocol/binary là một đợt false positive mới; khách UAE/VN không biết thêm exclusion, tỉ lệ churn tăng. Phải gửi mẫu cho Microsoft (WDSI) mỗi release.

### RT-10: Rủi ro vận hành server và hỗ trợ
- **Mức độ:** Cao
- **Vấn đề:** Hiện tại server = VPS + 3x-ui (Xray), account-server Node tạo link. MIRAGE-X đòi một daemon server mới không có trong 3x-ui: cài đặt, cập nhật, theo dõi, quản lý user/quota, tích hợp tạo share-link riêng (Share_link.rs phải thêm scheme), chứng chỉ/khóa Reality-QUIC, chọn site đích có H3 cho từng VPS.
- **Debug khi user UAE báo "không vào được":** với Xray/sing-box có log, có cộng đồng, có thể so với client khác (v2rayN, Hiddify) trên cùng link để khoanh vùng. Với protocol riêng: không có client thứ hai để đối chiếu, không có DPI để test tại UAE (Etisalat/du), lỗi có thể là UDP bị chặn, padding làm vượt MTU, site đích đổi H3, hoặc bug state machine fallback. Mỗi ticket thành một cuộc điều tra không có công cụ.
- **Nếu vẫn làm:** Cần người trực server và một bộ chẩn đoán (pcap phía server, log có cấu trúc gửi về) trước khi mở cho khách; đội nhỏ không có.

## Mức Trung bình

### RT-11: BBRv3 trong userspace "tiết kiệm pin, không bùng nổ như Brutal"
- **Mức độ:** Trung bình
- **Vì sao thổi phồng:**
  - BBRv3 chỉ có trong nhánh Google (Linux TCP, chưa vào mainline tính tới 2025), chưa có bản BBRv3 được kiểm chứng trong quinn (quinn có Cubic, NewReno, BBR "v1-ish" thử nghiệm). Viết BBRv3 nghĩa là tự port ~3k dòng logic mô hình và tự test fairness.
  - CC của QUIC userspace chỉ điều khiển kết nối QUIC ra ngoài. Phía trong, TCP của app vẫn có CC riêng (Windows dùng CUBIC); tunnel chỉ là một đường ống. Ở server, bên kia phía Internet, tunnel không điều khiển gì cả. Nếu traffic đi qua TUN của sing-box thì gVisor/system stack sở hữu bộ đệm phía trong.
  - Trên Windows, pacing userspace bị giới hạn bởi độ phân giải timer (mặc định 15.6 ms, cần `timeBeginPeriod` hoặc high-resolution waitable timer); không có UDP GSO tương đương Linux (Windows có USO từ Win11/Server 2022, quinn hỗ trợ một phần). Pacing chính xác ở >100 Mbps tốn CPU.
  - "Tiết kiệm pin" không có cơ chế: CC quyết định tốc độ gửi, không quyết định năng lượng radio.
  - Đúng một ý: Brutal (Hysteria2 với up_mbps) không fair và gây mất gói cho người khác; nhưng giải pháp đã có: Hysteria2 để trống bandwidth thì dùng BBR. Đây là một trường config, không phải giao thức mới.

### RT-12: Selective FEC khi mất gói >2%
- **Mức độ:** Trung bình
- **Vì sao không đáng:**
  - FEC phục hồi gói trước khi retransmit; nếu FEC nằm dưới QUIC thì QUIC thấy gói đến muộn (chờ nhóm FEC), RTT mẫu tăng giả và mất gói bị che; BBR ước lượng bandwidth (dựa trên delivery rate) và min_rtt sai, Cubic thì không giảm cwnd đúng lúc, nghĩa là tiếp tục gây nghẽn. Nếu FEC nằm trên QUIC (trong stream) thì vô dụng vì stream QUIC đã tin cậy.
  - Overhead: Reed-Solomon (k=10, m=2) là +20% băng thông để chịu 2/12 gói mất mỗi khối; mất gói *theo cụm* (Wi-Fi, di động, đúng kịch bản 2–5%) vượt m là FEC thất bại hoàn toàn, vẫn phải retransmit.
  - FEC thua retransmit khi RTT thấp (<50 ms), khi mất gói do nghẽn (FEC thêm tải vào chính chỗ nghẽn), và với tải bulk. Chỉ thắng với luồng thời gian thực RTT cao: tức là VoIP. Nhưng codec VoIP (Opus có in-band FEC, WebRTC có ULPFEC/FlexFEC) đã tự làm ở tầng ứng dụng, biết rõ ngữ nghĩa frame hơn tunnel.
  - "Phát hiện mất gói >2%" cần cửa sổ đo; bật/tắt FEC theo ngưỡng gây dao động.
- **Nếu vẫn làm:** Tăng băng thông, làm hỏng CC, lợi ích trùng với thứ app đã có.

### RT-13: Bảng so sánh 4.1/4.2 không cùng thứ nguyên
- **Mức độ:** Trung bình
- **Cụ thể:**
  - So *giao thức* (WireGuard, VLESS) với *đề xuất chưa có code*: cột MIRAGE-X là mục tiêu, các cột khác là đo đạc. Không có dòng nào là số.
  - "Tốc độ: rất cao (kernel)" cho WireGuard nhưng điều kiện kernel là của triển khai, không phải giao thức; trên Windows WireGuard cũng kernel (wireguard-nt) trong khi MIRAGE-X không có kernel trên Windows. Cột MIRAGE-X lấy ưu thế eBPF của server Linux để so với client.
  - "VLESS kém trên mạng mất gói (TCP-over-TCP)": đúng, nhưng MIRAGE-X fallback TCP cũng chính là TCP-over-TCP (RT-01); bảng không ghi.
  - "Hysteria2 tốn pin & nóng máy": không có số liệu; Hysteria2 và MIRAGE-X cùng là QUIC userspace, mức CPU cùng bậc.
  - "Chống AI: Có" là thuộc tính nhị phân cho một thứ chỉ đo được bằng TPR/FPR (RT-05). Reality được ghi "cơ bản" dù Vision có padding bắt tay.
  - "Lượng tử: WireGuard cần PSK": đúng; nhưng VLESS/Hysteria2 dùng TLS 1.3 Go, có X25519MLKEM768 mặc định từ Go 1.24 khi cả hai phía hỗ trợ, nên "chưa mặc định" đã lỗi thời.
  - Bảng 4.2: "NaiveProxy tốn RAM/CPU, chậm hơn WG" so cái tốn của một client với cái nhanh của một giao thức; "TUIC không có TCP fallback" trong khi MIRAGE-X cũng không có fallback thật (RT-01). Điểm mạnh của MIRAGE-X "cân bằng toàn diện" không phải là tiêu chí.
  - Trade-off §5: "khó audit" thừa nhận nhưng không lượng hoá (xem RT-08: 17–30k LOC mới so với ~4k của WG); "5-10% overhead" không nêu tải nào (RT-05: VoIP có thể +500%); "giới hạn mobile" trong khi sản phẩm là Windows, thực chất là giới hạn trên mọi client.

## Mức Thấp

### RT-14: "MASQUE khiến traffic trông giống duyệt web HTTP/3"
- **Mức độ:** Thấp
- **Vì sao:** Một phiên VPN là một kết nối QUIC kéo dài hàng giờ tới một IP, hai chiều cân bằng, không có kết nối DNS/HTTPS song song tới cùng domain như trình duyệt. Duyệt web H3 thật là nhiều kết nối ngắn tới IP CDN. Giống ở cấp gói đầu, khác ở cấp flow. Ngoài ra nhiều mạng (doanh nghiệp, một số ISP UAE) chặn hoặc hạ cấp UDP 443 và trình duyệt tự lùi về TCP; "mặc định QUIC" nghĩa là mặc định đi đường hay bị bóp nhất.

### RT-15: Active probing "trả về phản hồi hợp lệ 100%"
- **Mức độ:** Thấp (vì đã bao trong RT-04)
- **Vì sao:** Phản hồi của đích thật đúng, nhưng thời gian trả lời = RTT probe→VPS + RTT VPS→đích; so với RTT tới IP thật của site, chênh lệch đo được. Đây cũng là điểm yếu đã biết của Reality TCP; đặc tả gọi là 100% là sai.

---

## D. Kết luận

### D1. Trụ cột nào đáng, trụ cột nào không

| Trụ cột | Kết luận | Lý do |
| :--- | :--- | :--- |
| 2.1 Dual-Stack Transport | **Đáng, nhưng làm ở lớp điều phối**, bỏ lời hứa "zero-drop" | Chọn tự động giữa Reality/TCP và Hysteria2/QUIC, ghi nhớ theo mạng (SSID/gateway), fallback khi UDP chết cho kết nối mới. Làm được trong sing-box (`urltest`/`selector` + logic của daemon). Không giữ phiên qua chuyển transport. |
| 2.2 Polymorphic Reality + Padding | **Không đáng** (phần QUIC-Reality và padding/jitter toàn phần). Giữ Reality TCP + Vision. | RT-02, RT-04, RT-05. Chỉ đáng: xoay SNI đích/shortId/fingerprint uTLS theo server, Hysteria2 salamander khi QUIC bị nhận diện. |
| 2.3 BBRv3 + FEC | **Không đáng** | RT-11, RT-12. Tương đương thực tế: để trống bandwidth của Hysteria2 (BBR), hoặc đặt Brutal có giới hạn theo gói thuê bao. |
| 2.4 eBPF/XDP + Noise/ML-KEM | **Không đáng** | RT-03, RT-06. PQ lấy miễn phí qua TLS 1.3 hybrid khi sing-box/Xray build Go ≥1.24. |

### D2. 20% việc mang lại 80% giá trị cho 292VPN
1. **Health/failover không giết VoIP** (đã có hướng trong health.rs): đo per-outbound qua Clash API, không restart khi có kết nối VoIP sống, chuyển outbound cho kết nối mới thay vì restart process.
2. **Đa transport trên mỗi server và chọn tự động**: mỗi VPS phát cả VLESS-Reality (TCP 443) và Hysteria2 (UDP 443, salamander), client probe song song lúc kết nối (kiểu happy-eyeballs), nhớ kết quả theo mạng; UAE thường bóp UDP thì Reality thắng tự động.
3. **Đổi SNI đích/shortId/port nhanh từ phía server**: account-server phát cấu hình động (subscription có version), client tải lại không cần cập nhật binary. Đây là thứ thật sự quyết định sống còn khi bị chặn.
4. **Tách đường VoIP**: route riêng (process/port rule) cho MicroSIP/Zalo/WhatsApp tới outbound ổn định nhất (thường QUIC khi UDP sống, vì RTP qua TCP-over-TCP rất tệ), MTU TUN hợp lý (1400) để tránh phân mảnh.
5. **Chẩn đoán từ xa**: nút "gửi báo cáo" thu log sing-box, kết quả probe từng outbound, MTU, kết quả DNS, ISP/ASN; giảm thời gian xử lý ticket UAE từ "đoán" sang "đọc".
6. **Cập nhật sing-box theo nhịp upstream** (uTLS fingerprint mới, PQ, bản vá) và giữ chữ ký số ổn định để có danh tiếng SmartScreen.

### D3. Nếu buộc phải có "giao thức mới"
- **Nên là:** một lớp **điều phối/chính sách** (control plane) chạy trong daemon Rust: định dạng subscription có ký số, mô tả nhiều transport theo thứ tự ưu tiên + điều kiện (mạng, quốc gia, loại app), chiến lược probe/fallback, quy tắc route VoIP, kênh telemetry. Nó sinh ra config sing-box; data plane vẫn là giao thức đã được kiểm chứng (Reality, Hysteria2, có thể thêm TUIC/AnyTLS/ShadowTLS khi cần). Có thể đặt tên MIRAGE-X cho lớp này mà không nói dối.
- **Không nên là:** lớp **wire protocol/crypto** (bắt tay, đóng khung, padding, CC, FEC, mã hoá) tự viết. Đó là phần đắt nhất, khó audit nhất, dễ bị nhận diện nhất khi lỗi, và không mang lại giá trị đo được cho user Windows ở UAE/VN so với sing-box hiện có.
