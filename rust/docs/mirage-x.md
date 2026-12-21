# MIRAGE-X — Đặc tả chốt

Trạng thái: **quyết định**, không còn tranh luận. Tài liệu này là bản phân xử giữa
`docs/red-team.md` (15 finding) và `docs/blue-team.md` (kiến trúc lai MX1), cộng với
các phép đo chạy trên chính máy build.

Nơi nào hai đội mâu thuẫn, mục 1 nói rõ chọn bên nào và vì sao.

---

## 0. Một đoạn tóm tắt

MIRAGE-X **không phải** một giao thức mật mã mới. Nó là **lớp phiên + điều phối
carrier** chạy trên TLS 1.3 (rustls) và QUIC (quinn), cả hai đều đã được kiểm chứng
và đã cho post-quantum miễn phí. Phần do dự án viết là:

* định dạng record của đường hầm (24 byte header, `crates/wire` — đã xong);
* máy trạng thái phiên: đánh số, chống replay, chuyển carrier, tiếp tục phiên;
* chính sách chọn carrier (khi nào mở đường dự phòng, khi nào quay lại);
* đệm theo lớp lưu lượng, có tính bằng byte thật.

Toàn bộ phần này nằm trong Rust thuần, không `unsafe`, không phụ thuộc crate nào ở
tầng wire, và đã có 80 unit test.

---

## 1. Cái KHÔNG làm

Đây là phần quan trọng hơn. Mỗi dòng là một ý trong bản nháp MIRAGE-X gốc bị bỏ,
kèm lý do kỹ thuật và finding tương ứng.

| Bỏ | Vì sao | Nguồn |
|---|---|---|
| Handshake tự viết (Noise IK + ML-KEM) | TLS 1.3 qua rustls **đã** thương lượng `X25519MLKEM768` theo mặc định. Đo được trên máy build: nhóm KX đầu tiên trong danh sách là `Hybrid { classical: X25519, post_quantum: MlKem768 }`. Viết lại Noise IK là thêm ~5k dòng máy trạng thái chưa ai kiểm toán để có được đúng thứ đã có sẵn. | RT-06; đo trực tiếp |
| AEAD tự viết | Cùng lý do. TLS 1.3 record layer của rustls đã làm việc này, kèm chống nonce reuse và key update. | RT-06 |
| Nhồi khoá vào `Session ID` / `legacy_session_id` | RFC 9001 §8.4: trường này phải rỗng trong QUIC. Client gửi giá trị khác 0 sẽ bị server tuân thủ RFC ngắt kết nối. Đây là lỗi làm hỏng tính năng, không phải lỗi thẩm mỹ. | RT-02 |
| "Zero-drop" qua Connection Migration | Connection Migration của QUIC chỉ đổi 4-tuple trong cùng một connection UDP. Nó **không** chuyển sang TCP. Muốn UDP→TCP thì phải mở connection mới và tự bắc cầu ở tầng phiên. Đây chính là lý do tồn tại của `attach.rs`. | RT-01 |
| eBPF/XDP | Không tồn tại trên Windows. Windows có WFP (đã dùng cho kill-switch) nhưng đó là chặn gói, không phải data path userspace. | RT-03 |
| Reality-over-QUIC / polymorphic | Cần proxy UDP có trạng thái phía server và một site decoy TLS thật; chưa có ai làm và nó biến VPS thành bộ khuếch đại nếu viết ẩu. Hoãn sang M3 và chỉ làm phần không cần relay tự viết. | RT-04, RT-14, RT-15 |
| Đệm toàn bộ + jitter toàn bộ | Đo được: một gói thoại 212 byte thành 302 byte trên dây (42% overhead). Đệm lên bucket 640 làm nó thành 730 byte — **2,4 lần** lưu lượng, trả tiền gấp 2,4 lần cho cùng một giây thoại. Đệm không che được hình dạng burst, tỉ lệ hai chiều, hay sự thật là một IP nhận toàn bộ lưu lượng của người dùng. | RT-05; đo trong `overhead.rs` |
| BBRv3 tự viết | quinn đã có `Bbr`/`BbrConfig` (experimental) và `Cubic`. Chọn Cubic mặc định, BBR chỉ bật sau khi đo được trên tuyến thật. | RT-11 |
| FEC bật mặc định | RS(3,1) là +33% lưu lượng. Chỉ bật khi đo được mất gói >2% **và** người dùng bật chế độ chất lượng cuộc gọi. Không nằm trong M0. | RT-12 |
| Bảng so sánh "nhanh hơn WireGuard 3×" | Không cùng thứ nguyên: WireGuard là L3 tunnel với 60 byte overhead, không có handshake lấy được PQ. Bỏ khỏi tài liệu tiếp thị. | RT-13 |

**Điểm blue-team thắng red-team:** blue-team đề xuất client nhận lưu lượng qua
**SOCKS5 loopback** thay vì tự viết TUN/WFP data path. Điều này đúng và được nhận:
sing-box đã có sẵn outbound `socks`, nên chỉ cần thêm một outbound trỏ vào
`127.0.0.1:<port>` của mx-client và một routing rule. Không sửa sing-box, không
động vào driver, giữ nguyên 34/34 golden test split-tunneling. Đây là quyết định
lớn nhất tiết kiệm thời gian trong cả dự án.

---

## 2. Kiến trúc chốt

```
   ứng dụng (Zalo, MicroSIP, trình duyệt)
            │
            ▼
   sing-box.exe  ── route theo process/domain ──►  socks outbound
            │                                          │
            │                                          ▼ 127.0.0.1:10801
            │                                   ┌──────────────┐
            │                                   │  mx-client   │
            │                                   │  (trong      │
            │                                   │  292vpn-svc) │
            │                                   └──────┬───────┘
            │                                          │
            │                              ┌───────────┴───────────┐
            │                              ▼                       ▼
            │                        quinn/QUIC              rustls/TLS
            │                        (UDP 443)               (TCP 443)
            │                              │                       │
            ▼                              └───────────┬───────────┘
   WFP kill-switch                                 ▼
   (giữ nguyên)                              mx-server (VPS)
                                                   │
                                                   ▼
                                              Internet
```

Hai carrier là **hai thư viện khác nhau**, không phải hai mode của một thư viện:

* **Carrier UDP:** `quinn`, QUIC v1, ALPN `mirage-x/1`, datagram không tin cậy cho
  lưu lượng thời gian thực, stream cho lưu lượng cần thứ tự.
* **Carrier TCP:** `tokio-rustls`, TLS 1.3, ALPN `mirage-x/1`, khung độ dài tiền tố.

Cả hai kết thúc ở cùng một `Session` phía server. Việc một carrier mới "thuộc về"
phiên nào được chứng minh bằng `attach.rs` (70 byte, HMAC trên khoá suy ra từ TLS
exporter của carrier đầu tiên) — **không** có handshake thứ hai.

### Vì sao không tự viết data plane

Red-team đúng (RT-07, RT-08): data plane là nơi tốn thời gian nhất và dễ sai nhất.
Nhưng kết luận "nên bỏ data plane" là quá xa — nếu không có data plane thì không có
VPN. Cách đúng là **không viết cái đã có**: quinn lo congestion control, loss
recovery, PMTU discovery; rustls lo mật mã. Phần còn lại — thứ mà quinn và rustls
không làm được — mới là của dự án.

---

## 3. Định dạng trên dây

### 3.1 Record header — 24 byte

Đã cài trong `crates/wire/src/frame.rs`.

```
offset size field
     0    1 version  (WIRE_VERSION = 1; khác → từ chối)
     1    1 kind     (0 data, 1 control, 2 padding, 3 probe)
     2    2 flags    (LE; bit lạ → từ chối)
     4    2 epoch    (LE)
     6    2 payload_len (LE)
     8    8 session_id  (LE)
    16    8 sequence    (LE, 62-bit dùng được)
    24    …  payload
```

`flags` là `u16` với hằng số có tên chứ không phải enum, để bit lạ được **giữ lại và
bị từ chối tường minh**. Một enum sẽ lặng lẽ bỏ bit mà peer tương lai đặt, và lỗi sẽ
hiện ra như một lần lệch giao thức ngẫu nhiên thay vì "peer này mới hơn bạn".

`kind = Padding` tồn tại để một keepalive có thể được làm đúng cỡ một data record mà
không phải bịa payload giả; nó bị bỏ khi nhận.

### 3.2 Vì sao 24 byte, không phải 26

Bản nháp ghi 26. Hai byte đó là hệ quả của việc giả định `payload_len` là u16 (65535
byte tối đa) trong khi datagram QUIC tối đa đo được là **1434** byte — u16 dư sức, và
14 byte còn lại không có gì để chứa. Header gọn hơn nghĩa là payload lớn hơn trên
cùng một MTU, và với thoại thì mọi byte đều là tiền của người dùng. `MAX_PAYLOAD_LEN`
vì thế là 16 KiB: không phải vì giao thức cần, mà vì một peer không được phép bắt ta
cấp phát 64 KiB cho mỗi record trước khi kiểm tra bất cứ thứ gì.

### 3.3 Số đo thật, không phải giả định

Chạy `quinn` 0.11 + `rustls` 0.23 + `aws-lc-rs` trên máy build, loopback:

| Cấu hình | `max_datagram_size()` | Payload record |
|---|---|---|
| `initial_mtu(1500)`, không DPLPMTUD | 1434 | **1410** |
| bắt đầu 1200, DPLPMTUD leo lên | 1414 | 1390 |
| chưa DPLPMTUD xong (sàn) | 1162 | 1138 |

Bản đặc tả gốc giả định 1428 → 1402. Sai 8 byte theo hướng **lạc quan**, tức là nếu
cấp phát buffer theo tài liệu thì mọi gói lớn hơn 1402 sẽ bị `SendDatagramError`.

Hệ quả bắt buộc:

* MTU của TUN (khi có) phải bị kẹp theo **số đo được lúc chạy**, không theo hằng số.
* Trước khi DPLPMTUD xong, kẹp ở 1138. Một gói thoại 212 byte vẫn lọt thoải mái.
* `overhead.rs` ghim cả ba con số để nâng cấp quinn làm đổi chúng thì test đỏ.

### 3.4 PMTU là theo chiều, và hai đầu không bằng nhau

Đo được trong một lần bắt tay QUIC loopback giữa client và server cùng process: sau
khi dò xong, client thấy ngân sách record **1350** byte còn server thấy **1098** —
cách nhau 252 byte, và bên nhỏ hơn là bên gửi ít hơn.

Đây không phải lỗi. Mỗi đầu tự dò hướng của mình, nên hai số không bao giờ buộc phải
bằng nhau. Hệ quả thiết kế mà cách đọc ngây thơ "MTU là 1500" hiểu sai:

* Bên **nhận** không quan sát được ngân sách của bên gửi, nên nó phải chấp nhận
  record cỡ theo ngân sách của **peer**. Vì thế `MAX_PAYLOAD_LEN` (16 KiB) phải lớn
  hơn nhiều lần mọi MTU đường đơn, và chỉ bên **gửi** mới kẹp theo ngân sách của mình.
* Một bên nhận kẹp theo PMTU của chính nó sẽ **loại bỏ record hợp lệ của peer** — lỗi
  này khó thấy vì nó chỉ xuất hiện khi hai chiều lệch nhau, tức là thường xuyên trên
  mạng thật nhưng hiếm khi trên loopback đối xứng.

---

## 4. Chính sách carrier

`crates/wire/src/carrier.rs`. Quy tắc, theo thứ tự ưu tiên:

1. **Mở đường dự phòng trước khi đường chính chết.** Ngưỡng mở là 400 ms stall (một
   RTT xấu), ngưỡng chuyển hẳn là 1200 ms. Chờ cho UDP chết hẳn rồi mới mở TCP nghĩa
   là mất ít nhất một RTO của TCP cộng một RTT bắt tay TLS — trong cuộc gọi đó là
   khoảng lặng nghe thấy được.
2. **Dwell 3 giây chống flap.** Carrier mới phải sống 3 s trước khi được chuyển hẳn.
   Không có dwell thì một mất gói đơn lẻ làm carrier nhảy qua lại và mỗi lần nhảy là
   một lần bắt tay.
3. **Quay lại UDP cần nhiều bằng chứng hơn ở lại.** 5 probe tốt liên tiếp mới xét
   quay lại; 1 probe xấu là đủ để rời đi. Bất đối xứng này là cố ý: ở lại TCP thì
   chậm, nhảy về UDP hỏng thì mất cuộc gọi.
4. **Standby rảnh thì đóng.** Một standby không được thăng cấp thì theo định nghĩa là
   không dùng; giữ nó mở mãi là cách biến một lần blip thành một kết nối TCP thường
   trực trên server.

Trạng thái nằm trong `CarrierController`, hàm thuần trên `(now_ms, Observation)`,
nên test được toàn bộ bằng bảng thời gian giả - không cần mạng, không cần `sleep`.

**Trạng thái hiện tại: chính sách đã viết và test đủ, nhưng chưa có ai gọi nó.**
`CarrierController` không được khởi tạo ở đâu ngoài chính file của nó, và daemon
không gọi `Tunnel::swap`: không có supervisor nào mở standby rồi đẩy `Observation`
vào. Hành vi thật khi carrier chết là loop kết thúc (`StopReason::CarrierClosed`
hoặc `SendFailed`), `check_engine_exit` dỡ cả engine lẫn tunnel, rồi
`schedule_retry` nối lại từ đầu theo backoff. Nghĩa là mất UDP hiện ra với người
dùng như một lần rớt kết nối rồi tự nối lại, không phải như một lần chuyển
carrier êm. Còn một chỗ chặn nữa: `Tunnel::start` vứt `TunnelConfig` (kể cả pin)
sau khi dựng xong, nên người gọi bên ngoài cầm `Tunnel` cũng không thể tự mở
carrier dự phòng. Bốn quy tắc trên là thiết kế của M4 (mục 11.2); chúng chỉ có
hiệu lực khi một supervisor nối `CarrierController`, `senders.swap_carrier` và
việc giữ config lại với nhau. Quy tắc 1 nói "một RTT xấu" trong lúc các ngưỡng
400/1200 ms vẫn là hằng số open-loop; từ lượt đo RTT (§10) thì con số đó đã có
trong `LoopStats.rtt_ms`, nên supervisor đọc được thay vì đoán.

---

## 5. Tiếp tục phiên khi đổi carrier

Vấn đề: TLS trên carrier thứ hai chứng minh *danh tính server* và *toàn vẹn đường
truyền*, nhưng không nói được *kết nối này muốn vào phiên nào*.

Giải: `attach.rs`.

```
attach_key = HKDF-Expand-SHA256(
    tls_exporter("EXPORTER-MIRAGE-ATTACH", 32),
    "mirage-attach-key-v1", 32)
```

Exporter đã ràng vào toàn bộ transcript TLS của carrier đầu, nên khoá mạnh ngang
carrier đó và không cần KEX mới. Carrier thứ hai chứng minh sở hữu bằng HMAC-SHA256
trên 38 byte thông điệp, và tag được kiểm **bên trong** phiên TLS của chính nó — nên
vừa không giả được, vừa được bảo vệ khi truyền.

Ba luật mà bên kia không thể thương lượng:

* `attach_seq` phải tăng ngặt. Attach bị bắt và phát lại không được trả lời — trả lời
  một replay là cho kẻ quan sát quyền giữ phiên sống (hoặc giết nó) bao lâu họ muốn.
* `last_rx_seq` không được lùi. Lùi nghĩa là gửi lại record đã nghỉ hưu, tức là đưa
  bản sao lên dây.
* Response phải echo đúng nonce bên gửi đã chọn, và nonce bị tiêu sau **một** lần thử
  kể cả khi sai.

Bốn ràng buộc nữa, chỉ lộ ra lúc viết code chạy thật:

* **Record attach là ngoài băng.** Nó đánh `attach_seq`, không đi qua `Session::issue`
  và không được đưa vào `Session::receive` của peer — nếu không thì số thứ tự nhỏ của
  nó bị cửa sổ replay coi là trùng, và kẻ ở giữa chỉ cần gửi attach rác là làm lệch
  trạng thái chống trùng của cả phiên. `FIRST_ATTACH_SEQ = 1`, mỗi lần attach tăng một.
* **Attach dùng carrier *đầu tiên* để khoá.** `attach_key` derive từ exporter của
  phiên TLS mở màn, không phải carrier đang mang record attach. Carrier mới chỉ chứng
  minh sở hữu cái đã có; đó là toàn bộ lý do nó không cần KEX riêng. Server giữ khoá
  này trong registry theo `session_id`, client tự sinh `session_id` ngẫu nhiên khác 0
  và server đọc nó từ record đầu tiên.
* **Ngân sách record chỉ được hạ, không được nâng.** Ring giữ record đã đóng gói
  (để còn phát lại sau ACK), nên đổi sang carrier hẹp hơn không cho phép *re-chunk*
  cái đã nằm trong ring. Vì vậy `set_record_budget`/`set_max_chunk` dùng `fetch_min`,
  và `refresh_chunk_budget` kẹp theo `link.max_record().min(MIN_PATH_RECORD)` với
  `MIN_PATH_RECORD = 1024`: mọi carrier phải chở được ít nhất mức đó thì session mới
  nhận, nếu không một lần failover UDP→TCP sẽ làm cả tunnel bị reset vì `frame too
  large`.
* **Một record không được pack chung với `Data` khác luồng.** `Data` chiếm cả record;
  frame điều khiển (`Ack`/`Window`/`OpenOk`) đi record riêng. Độn chung làm bên nhận
  phải vừa giải mux vừa giải control trong một lần đọc, và làm mất tính chất "một record
  mất là mất đúng một chunk của một luồng".

Carrier chết giữa chừng không giết loop. Khi `recv`/`send` hỏng mà đang chờ kết quả
attach (`resume_pending`), loop đánh dấu `carrier_dead`, ngừng mọi arm chạm tới carrier
cũ và chờ `Handshake::Ready` hồi sinh; chỉ khi không có gì đang bay (`Handshake::Failed`,
kênh swap đóng, hoặc không resume gì cả) phiên mới kết thúc. Thiếu quy tắc này thì failover
thành công hay chết tuỳ vào việc scheduler bên kia drop carrier cũ trước hay sau khi
gửi answer — lỗi chỉ tái hiện trên máy tải cao.

---

## 6. Đệm: chỉ ở nơi nó đổi được gì

`crates/wire/src/pad.rs`.

Đệm ở ba chỗ:

* record bắt tay/điều khiển — kích thước cố định ở đây là một luật DPI một dòng;
* keepalive lúc rảnh — nếu không, nó là một beacon chu kỳ đều đặn cỡ cố định;
* 4 record đầu của phiên — burst mở đầu là chỗ dễ nhận nhất.

Sau đó **tắt**. Truyền khối lượng lớn toàn record đầy, không còn chỗ đệm; thoại là
40–200 byte mỗi 20 ms, đệm lên 1200 là nhân hoá đơn lên sáu lần.

Bucket thô có chủ ý: 64, 128, 192, 256, 384, 512, 640, 768, 896, 1024. Một tập dày
đặc tự nó là dấu vân tay của bản cài đặt.

Ngân sách byte (`overhead.rs`), số thật:

| Lưu lượng | Trên dây | Người dùng | Overhead |
|---|---|---|---|
| Record đầy trên đường 1500 | 1500 | 1410 | **6,0%** |
| Thoại G.711 20 ms, không đệm | 302 | 212 | **42%** |
| Thoại nếu đệm lên 640 | 730 | 212 | **244%** |

Tuyên bố "5–10%" trong bản nháp chỉ đúng cho dòng đầu. Dòng thứ hai là con số thật
cho lưu lượng mà sản phẩm này thực sự chở, và nó không phải khuyết điểm của giao
thức — nó là tính chất của việc gói nhỏ.

---

## 7. Mô hình mối đe dọa: cái gì thực sự được bảo vệ

Nói thẳng để không bán quá:

**Được bảo vệ:**

* Nội dung và metadata tầng ứng dụng không đọc được bởi ISP hay bất kỳ ai trên đường.
* Kẻ quan sát thụ động không phân biệt được MIRAGE-X với TLS 1.3 thông thường ở
  mức gói tin.
* Chống replay ở tầng phiên (cửa sổ 4096 bit), chống replay attach, chống lùi
  sequence.
* Chống khuếch đại: server không gửi trả gì lớn hơn gói nhận được trước khi xác thực.
* Post-quantum ở tầng trao đổi khoá (X25519MLKEM768), nên lưu lượng bắt được hôm nay
  không giải mã được bằng máy lượng tử sau này — **với điều kiện** TLS 1.3 dùng
  nhóm đó, đã đo là có.
* Danh tính server, **chừng nào link còn `cert=`**. Đó là điều kiện chứ không phải sở
  thích: không pin thì rustls chẳng có gì để so, và máy đầu tiên trả lời bắt tay đọc
  được cả phiên. `TunnelConfig::open` vì thế từ chối quay số khi `pin == None` (xem mục 10); cờ `trust_any_certificate()` chỉ dành cho bench và test.
* **Quyền được dùng node**, chừng nào node còn chạy với `--node-key`. TLS nói client
  đang nói với đúng máy, không nói ai đang nói với máy đó — nên trước khi có mắt này,
  bất kỳ ai bắt tay xong đều được relay hộ. `docs/blue-team.md` đã thiết kế `user_psk`
  từ đầu; bản dựng này chốt ở mức thô hơn và đủ dùng: một PSK cho cả node, chứng minh
  trong record điều khiển đầu tiên của phiên (`Control::Hello`), buộc vào session id,
  carrier và attach key của chính bắt tay đó.
* **Node không còn là cầu tới mạng nội bộ của chính nó.** Bộ lọc đích
  (`crates/engine/src/policy.rs`) chặn loopback, link-local, CGNAT, ULA, multicast và
  `0.0.0.0/8` trước khi DNS chạy và kiểm lại từng địa chỉ DNS trả về — nên
  `169.254.169.254` không tới được bằng cách trỏ một tên vào nó. Cờ `--allow-private`
  / `--allow-loopback` là hai cách duy nhất nới, và cả hai phải nói rõ.

Hai mắt đó đi cùng nhau vì chung một lý do: kẻ quét cổng không được học gì thêm từ việc
bị từ chối. Node khóa sai thì **đóng carrier, không trả lời một byte nào** — không
`OpenErr`, không alert, không mã lỗi riêng. Một câu trả lời khác biệt chính là cái máy
quét cần để phân loại "cổng này là VPN node có khóa".

**Không được bảo vệ:**

* **Không che được rằng đây là VPN.** Hình dạng burst, tỉ lệ hai chiều, thời lượng
  flow, và việc một IP nhận toàn bộ lưu lượng của người dùng đều còn nguyên. Đệm
  không sửa được mấy thứ này.
* **Không chống được DPI chủ động đối chiếu với danh sách chặn IP/SNI.** Nếu IP VPS
  bị chặn thì giao thức không cứu được; phải đổi IP.
* **Không chống được fingerprint TLS nếu rustls khác Chrome.** Đây là rủi ro còn lại
  lớn nhất, xem mục 9.
* **Không chống được kẻ tấn công chủ động kiểm tra server.** Blue-team đề xuất trả
  lời hợp lệ 100% bằng site decoy — làm được nhưng cần hạ tầng (site thật, chứng chỉ
  thật) và nằm ngoài M0.

---

## 8. Lộ trình

Mốc và tiêu chí nghiệm thu **đo được**. Mốc nào không có số thì không phải mốc.

### M0 — Lõi phiên (xong)

| Việc | Xong khi |
|---|---|
| `mirage-wire`: frame, seq, replay, sendring, carrier, pad, overhead, attach | ✅ 89 test xanh, clippy `-D warnings` sạch |
| `mirage-session`: máy trạng thái phiên trên trait `Link` | ✅ 24 test; chuyển carrier giữa chừng không mất/không trùng byte |
| `mirage-transport`: `QuicLink` (quinn) + `TcpLink` (tokio-rustls) | ✅ 19 unit + 6 test carrier thật; QUIC bắt tay, DATAGRAM cỡ MTU, exporter khớp hai đầu, độ mất hàng đợi ghi rõ |
| `vpn-proto`: hợp đồng IPC của 2.0 | ✅ 19 test; mọi `Command` roundtrip, `KillSwitchReset` giữ làm no-op |

### M1 — Chạy được thật

Vertical slice: SOCKS5 loopback → `TunnelCore` → `Session` → QUIC → `mx-server` → echo,
rồi ép failover UDP→TCP.

| Việc | Xong khi |
|---|---|
| `mirage-mux`: frame, luồng, credit, half-close, write queue | ✅ 52 test; id chia parity, credit cấp lại khi tiêu thụ |
| `mirage-relay`: pump socket↔tunnel, `TunnelReader`/`TunnelWriter` | ✅ 28 test; `write` là "hết byte hoặc lỗi", không bao giờ nhận `Ok` cho phần cắt cụt |
| `mirage-socks5`: parser SOCKS5 + reply code từ tên miền/IP bị từ chối | ✅ 19 test; `Host unreachable` không thành hang |
| `mirage-engine`: loop runtime + attach/resume + registry | ✅ 83 test; epoch lệch bị từ chối, carrier chết giữa handshake thì chờ chứ không chết |
| `mx-server`: QUIC + TCP dùng chung một registry, peek record đầu phân nhánh Attach/New | ✅ im lặng với attach lạ, `HELLO_TIMEOUT` 15 s |
| Luồng TCP thật qua tunnel, 1 MiB byte đủ và đúng thứ tự | ✅ `one_megabyte_of_real_bytes_survives_the_whole_stack` |
| Cùng tunnel chạy trên carrier TCP | ✅ `the_same_tunnel_works_over_the_tcp_carrier` |
| Ép failover: một record mất → chuyển carrier → backlog sang nguyên vẹn | ✅ `a_lost_record_is_healed_by_moving_onto_the_tcp_carrier`, `a_session_can_be_attached_more_than_once` |
| Tunnel nhúng vào `292vpn-svc`: daemon dịch `carriers()` sang `Dial`, gọi `Tunnel::start` một lần, SOCKS5 `127.0.0.1:0`, port vào config | ✅ `manager.rs::start_tunnel` + `mirage_dial`, 76 test của daemon xanh |
| sing-box thật nhận config MIRAGE-X mà builder sinh ra | ✅ `cargo xtask check-singbox` → 37/37, gồm 3 fixture `mirage-*` |
| Chuỗi ba tiến trình chạy thật | ✅ `singbox_and_the_tunnel_move_bytes_together`, cả hai carrier |
| Đường hầm chết bị phát hiện chứ không báo "đang bảo vệ" | ✅ `check_engine_exit` xem `tunnel.is_up()` mỗi tick. Mảnh dưới được test (`runtime_tests::a_carrier_that_dies_with_nothing_in_flight_ends_the_session`), mảnh trên là daemon nên chưa có — xem §11 |


M1 **xong**. Tiêu chí "duyệt web qua tunnel được và golden test split-tunneling xanh"
đã đạt: golden vẫn giữ nguyên số case của bản 2.0 và `mirage_config` thêm ba case mới.

### M2 — Chất lượng thoại

Lane ưu tiên cho RTP, đo bằng `VoiceProbe` đối chứng với VLESS/Hysteria2 hiện tại.
Xong khi: mất gói 5% thì p99 thêm ≤ 15 ms so với đường gốc, và không rớt cuộc gọi khi
rút mạng chuyển WiFi→4G.

| Việc | Xong khi |
|---|---|
| UDP có đường qua tunnel: `UDP ASSOCIATE` + `Kind::OpenUdp` + framing + relay hai đầu | ✅ `mirage-client/tests/udp.rs` 9 test e2e: một gói round-trip nguyên vẹn, ba gói không dính, hai đích không lẫn, origin câm không chặn flow sau, gói từ host khác không được relay, relay chết theo control connection |
| Số liệu p90/p99 trên 10 phút call, so với VLESS/Hysteria2 | ⬜ chưa có — cần node thật (§11 mục 5) và `VoiceProbe` chạy trên đó |
| Ngân sách "mất gói 5% thì p99 thêm ≤ 15 ms" | 🟡 **gần đạt**, số mới nhất: p99 16,5 ms (đường sạch 0,76), max 16,8, 0/400 vượt 150 ms. Trước đó p99 dao động 17 → 140 ms tuỳ chạy, vì report bị mất thì phải chờ `RETRANSMIT_TIMEOUT` (§10, mục đuôi trễ) |
| Phép đo có thể chạy lại | ✅ `cargo test --release -p mirage-client --test udp -- --ignored --nocapture` — hai test `measure_udp_*` |

### M2b — Node không còn là open relay (xong)

Hai lỗi, một gốc: `tls.rs` dựng server với `with_no_client_auth()` và `mx-server` dial
mọi đích client gửi tới. Node đặt ở VPS vì thế vừa là proxy cho người lạ, vừa là đường
vào `169.254.169.254` và mạng nội bộ của chính cái VPS đó.

| Việc | Xong khi |
|---|---|
| `Control::Hello` + layout proof (`wire/src/hello.rs`) | ✅ `mirage-wire` 116 test; proof buộc vào `session_id ‖ carrier ‖ attach_key`, verify constant-time |
| `NodeKey` (`transport/src/node.rs`) | ✅ 6 test; hex 64 ký tự, tha dấu phân cách, từ chối toàn 0, `Debug` không in key |
| Node xét proof, sai thì im lặng (`engine/runtime.rs`) | ✅ `StopReason::Unauthorized`; các test `a_wrong_proof_closes_the_carrier_without_answering`, `a_proof_for_another_session_does_not_count`, `a_stream_asked_for_before_the_proof_closes_the_carrier`, `a_proof_is_the_first_record_out`, `a_replayed_proof_still_authorises_after_the_carrier_changes`, `announcing_without_an_exporter_says_so_instead_of_sending_an_unverifiable_proof` |
| Proof sống qua đổi carrier | ✅ proof đi *trong* phiên (record điều khiển, có seq, được replay lên carrier mới) chứ không gửi ngoài băng tần như attach |
| `RelayPolicy` (`engine/src/policy.rs`) | ✅ chặn trước DNS và chặn lại từng địa chỉ DNS trả về; IPv4-mapped trong IPv6 bị gấp về phán quyết IPv4, dạng deprecated `::a.b.c.d` từ chối |
| CLI node: `--node-key` / `--allow-private` / `--allow-loopback` / `--print-link` | ✅ in link ra stdout, log chỉ fingerprint |
| `mirage://` có `key=` (`core/src/mirage.rs`) | ✅ 6 test mới; round-trip `to_link()`/parse, `redacted()`, `Debug` che key, refuse `key=` rỗng/toàn 0/sai độ dài |
| Bằng chứng cuối phía thế giới thật | ✅ `crates/mx-server/tests/node_key.rs` 6 test e2e trên QUIC thật, gồm **đích không hề nhận connect nào** khi client bị từ chối, và "không key" với "sai key" cho cùng một kết quả quan sát được |
| Không phá client cũ | ✅ node không đặt key thì chạy y như trước; client không có `key=` vẫn dùng được node mở, và proof thừa gửi tới node mở bị bỏ qua im lặng |

### M3 — Chống DPI chủ động (tùy chọn)

Site decoy, chứng chỉ thật, trả lời active probing. Chỉ làm nếu M1/M2 đo được là bị
chặn ở thực địa — không làm trước.

### M4 — Đo bền

`xtask soak`: 100 vòng connect/disconnect + 50 lần ép failover. Không rò RAM quá 1,5×
baseline, không process mồ côi, không fd rò.

Hai công cụ, hai mục đích khác nhau:

* `tools/soak.ps1` (giữ từ bản 2.0, chạy `292vpn-svc --console` rồi gọi `292vpnctl` qua pipe):
  canh rò process và RAM qua vòng đời connect/disconnect. Chưa chạy hết khung giờ trên máy này vì
  bản 2.0 đang cài chiếm pipe (§11 mục 4) — nợ, không phải mốc đã đạt.
* `cargo xtask soak --failover N`: chạy `mirage-client/tests/supervisor.rs` ở `--release` với
  `MX_FAILOVER_ROUNDS=N`. Mỗi vòng dựng node mới trên cả hai carrier, giết QUIC giữa phiên, đòi
  supervisor đổi sang TCP mà stream cũ còn nguyên byte, rồi đòi `Registry` của node rỗng sau khi
  tunnel đóng — rò một slot phiên mỗi failover là thứ vòng này bắt. Đây là test in-process nên
  chạy được cả trên máy đã cài 2.0.

---

## 9. Rủi ro còn lại, xếp theo mức thật

1. **Fingerprint TLS/QUIC khác Chrome.** rustls gửi ClientHello khác Chrome ở thứ tự
   extension, tập nhóm KX, và cách đệm. DPI ở UAE đã chặn theo kiểu này. Giảm thiểu:
   M1 dùng domain thật + chứng chỉ ACME thật để DPI không có lý do soi tiếp; nếu vẫn
   bị chặn thì phải thay ClientHello builder — và đó là lý do `Carrier` là trait chứ
   không phải struct cụ thể.
2. **`aws-lc-rs` build trên Windows MSVC tĩnh.** Đã build được trên máy này với
   CMake, nhưng build tĩnh `+crt-static` cho Win10 cũ chưa kiểm. Nếu vướng: `ring`
   làm provider dự phòng, mất PQ nhưng vẫn chạy.
3. **Một khoá cho cả node.** `key=` là bí mật chung, không phải per-user: link rơi vào tay ai
   thì người đó dùng node thoải mái, và cách thu hồi duy nhất là đổi key — mọi client phải lấy
   link mới. Không có danh sách thu hồi, không có key theo thiết bị. `docs/blue-team.md` §3.5 đã
   thiết kế `user_psk` theo từng máy; con đường đó vẫn đúng khi số user lớn, nhưng nó cần
   `account-server` cấp phát, tức là mục 5 của §11. Trước mắt: đừng phát cùng một link cho nghìn
   người.
4. **Không có ai vận hành server.** Một VPS bị chặn IP là mất toàn bộ người dùng trên
   VPS đó. Cần ít nhất hai IP và một quy trình đổi nhanh.
5. **Thoại vẫn 42% overhead.** Không sửa được ở tầng giao thức; nó là toán học của
   gói nhỏ. Chỉ giảm được bằng cách bỏ đệm (đã bỏ) và bằng header gọn (đã 24 byte).

---

## 10. Trạng thái mã nguồn

```
crates/wire/src/          mirage-wire — không phụ thuộc crate ngoài
  lib.rs        hằng số, phạm vi crate, tái xuất
  frame.rs      record 24 byte, decode_one, Flags
  seq.rs        SeqCounter, EpochLedger (adopt có kiểm soát, restore nội bộ)
  replay.rs     ReplayWindow 4096 bit, shift theo word
  sendring.rs   SendRing, Overrun, Contiguous
  carrier.rs    CarrierController, Observation, Signal, dwell 3 s (Probe chưa ai gửi — §11 mục 2)
  pad.rs        PadPolicy, Padder, TrafficClass, bucket
  overhead.rs   ngân sách byte với số đo thật
  attach.rs     Attach 70 byte, AttachGuard, trait Mac
  ctrl.rs       Control: Ack, Sack (báo lỗ), Resume/ResumeOk/ResumeReject, Attach, Hello
  hello.rs      chữ ký node key: signed_region, PROOF_LEN, verify constant-time

crates/session/src/       mirage-session — vòng đời record, chống trùng
  lib.rs        Session, issue/ack/replay/switch_to/receive, Inbound, Stats

crates/transport/src/     mirage-transport — adapter carrier
  lib.rs        trait Link, LinkError, attach_key_from_exporter
  tls.rs        cấu hình TLS 1.3 + PQ, pin chứng chỉ
  quic.rs       QuicLink (quinn, DATAGRAM), server/client endpoint
  tcp.rs        TcpLink (tokio-rustls), khung độ dài 4 byte BE, chịu mất định vị
  node.rs       NodeKey 32 byte, hex có dấu phân cách, hello_proof/verify_hello, Debug che key

crates/proto/src/         vpn-proto — hợp đồng IPC, giữ nguyên từ 2.0
  lib.rs        Request/Response/Reply/ErrorCode
  command.rs    Command (KillSwitchReset giữ lại làm no-op)
  event.rs      Snapshot/Event/VpnState/KillSwitchState (trường giữ, không thi hành)
  frame.rs      khung JSON 4 byte LE, cả async và sync
  profile.rs    Node/Profile/Protocol (+ MirageX, + is_native)
  settings.rs   Settings/RouteMode/AppEntry
  obf.rs        obfuscation hằng chuỗi lúc biên dịch

crates/mux/src/           mirage-mux — nhiều luồng trên một phiên
  frame.rs      Frame, Kind, HEADER mux, encode/decode
  mux.rs        Mux: pack theo budget, bảng luồng, cửa sổ credit
  stream.rs     StreamId, StreamState, nhận frame vào đúng luồng

crates/relay/src/         mirage-relay — bơm byte hai chiều, không biết giao thức
  pump.rs       TunnelReader/TunnelWriter, copy socket↔tunnel, Copied
  chunk.rs      kẹp kích thước read theo writable
  halfclose.rs  Fin một chiều, Rst huỷ gấp

crates/socks5/src/        mirage-socks5 — mặt tiền loopback cho sing-box
  lib.rs        greeting + CONNECT, Target, reply code, không AUTH

crates/engine/src/        mirage-engine — cái khiến mấy crate kia chạy cùng nhau
  lib.rs        tái xuất
  tunnel.rs     TunnelCore: ngân sách record, outbox, open/accept, điều khiển mux
  handle.rs     StreamHandle tách reader/writer, credit nguyên tử, set_max_chunk
  resume.rs     AttachMac, Registry, classify/resume/admit, seal_attach, Handshake
  runtime.rs    Connection loop: select carrier↔tunnel, swap, adopt, keepalive/Silent, báo lỗ + hỏi lại, Hello/xét node key, StopReason::Unauthorized
  rtt.rs        Rtt: Jacobson/Karels từ poke và báo lỗ; rto()/sparse_rto(), RTO_MIN/SPARSE_MIN/RTO_MAX
  policy.rs     RelayPolicy: đích nào node được dial — pre-DNS và sau DNS, Denied, IPv4-mapped
  udp.rs        DgramStream: [2 byte BE + payload] trên một luồng mux, bơm hai chiều UDP_IDLE

crates/mx-server/src/     mx-server — phía nghe, QUIC + TCP một registry
  lib.rs        serve: peek record đầu, phân nhánh Attach/New, HELLO_TIMEOUT, NodePolicy
  main.rs       cấu hình, endpoint, hai listener dùng chung Registry, --node-key/--allow-*/--print-link

crates/mirage-client/src/ mirage-client — phía gọi, nhúng được vào daemon
  lib.rs        Preference/Dial/Destination/TunnelConfig::node → plan()/open(), Tunnel, swap, start_supervised
  failover.rs   Supervisor: chờ CarrierHealth, mở standby, swap; SupervisorStatus
  main.rs       binary đối chứng: listen SOCKS5, nối server, in số liệu

crates/core/src/          vpn-core — dựng config sing-box, parse share link
  singbox.rs    BuildInput (+ MirageEndpoint), build() → JSON, split_plan, rules
  mirage.rs     mirage:// → MirageLink {host, port, tcp, mode, pinned_cert, node_key}, carriers(), to_link()/redacted()
  share_link.rs vless/trojan/ss/hy2/wg/http/socks5
  process.rs    tiến trình đang chạy cho rule chọn theo app, error.rs

crates/singbox/src/       vpn-singbox — chạy sing-box như con tiến trình
  singbox.rs    SingBoxConfig::spawn, RunningSingBox::{has_exited, stderr_tail, terminate}
  health.rs     EngineEvent/Ready, ba probe liên tiếp thì khai tử
  wireguard.rs  validate_config, wg-debug
  clash.rs      external controller + parse số liệu thống kê

crates/svc/src/           292vpn-svc — daemon, cái giữ đường hầm và engine cùng lúc
  main.rs       SCM, --console, --purge-filters (đường cứu mạng)
  manager.rs    actor: start_engine → start_tunnel rồi mới spawn sing-box, check_engine_exit
  state.rs      máy trạng thái, Transition::EngineExited, uptime
  store.rs      config.json + quyền chọn; device.rs, backoff.rs, update.rs
  pipeserver.rs winpipe.rs winservice.rs — pipe named, ACL, SCM

crates/ctl/src/main.rs    292vpnctl — client dòng lệnh của cùng hợp đồng IPC
crates/ui/                292vpn-ui — Slint tray + cửa sổ; app.slint, model.rs, link.rs
crates/xtask/src/         cargo xtask — build/stage/installer/sign/manifest/soak
crates/winsys/src/        vpn-winsys — pipe, paths, service, proxy, netinfo, purge.rs
```

Tổng: **804 test** (116 wire · 32 session · 34 transport · 58 mux · 20 relay · 25 socks5 ·
160 engine · 47 client · 60 core · 19 proto · 48 winsys · 19 api · 15 singbox · 86 svc ·
6 ctl · 23 ui · 28 xtask · 8 mx-server), clippy `-D warnings` sạch trên toàn workspace. Mười test bị
`#[ignore]` vì chúng là phép đo hoặc cần `sing-box.exe`:

```
cargo test --workspace
cargo test -p mirage-client --test throughput -- --ignored --nocapture
cargo test -p mirage-client --test ceiling   -- --ignored --nocapture
cargo test --release -p mirage-client --test udp -- --ignored --nocapture
cargo test -p vpn-svc --test singbox_end_to_end -- --ignored --nocapture
cargo xtask check-singbox        # 37 config, gồm 3 fixture MIRAGE-X
cargo clippy --workspace --all-targets -- -D warnings
```

### Cái gì đã được kiểm chứng bằng cách chạy, không phải bằng tài liệu

| Điều | Test |
|---|---|
| `X25519MLKEM768` thật sự được chào và đứng đầu | `transport/tests/carriers.rs`, `transport/src/tls.rs` |
| Exporter TLS khớp hai đầu qua QUIC thật | `a_quic_connection_carries_a_full_size_datagram_and_shares_the_exporter` |
| DATAGRAM cỡ tối đa gửi/nhận được | cùng test trên |
| PMTU bất đối xứng giữa hai chiều | cùng test trên (`MEASURED_PMTU_ASYMMETRY`) |
| Đổi carrier giữa chừng không mất/không trùng byte | `session::switching_carriers_delivers_every_byte_exactly_once` |
| Ring tràn là lỗi cứng, không âm thầm bỏ gói | `session::the_ring_refuses_to_evict_and_says_so` |
| Đệm không làm thoại đắt gấp ba | `wire::overhead::padding_voice_to_a_bucket_is_catastrophic` |
| Hợp đồng IPC 2.0 vẫn đọc được | `proto::every_command_roundtrips_including_the_retained_no_ops` |
| `attach_key` hai đầu khớp nhau qua TLS thật, không phải hằng số dùng chung | `transport/tests/carriers.rs` |
| Attach bị phát lại hoặc lùi số thứ tự không được trả lời | `wire::attach::a_replayed_attach_request_is_rejected`, `a_sequence_regression_is_rejected` |
| Attach không thuộc về phiên này bị loại trước khi chạm tới tag | `resume::a_record_for_another_session_is_refused_before_the_tag_is_looked_at` |
| Attach cho phiên lạ → im lặng, không RST, không đáp án | `an_attach_for_an_unknown_session_is_answered_with_silence` |
| Mất một record trên UDP → TCP chở lại đúng backlog, đủ byte | `a_lost_record_is_healed_by_moving_onto_the_tcp_carrier` |
| Một phiên attach được hơn một lần | `a_session_can_be_attached_more_than_once` |
| Carrier chết trước khi answer tới → loop chờ, không giết phiên | `a_carrier_that_dies_mid_handshake_waits_for_the_switch` |
| Carrier chết khi không có gì đang bay → phiên kết thúc, không treo | `a_carrier_that_dies_with_nothing_in_flight_ends_the_session` |
| Carrier hẹp hơn không nhận record vượt trần chung | `a_wide_carrier_still_builds_records_the_narrower_one_could_carry` |
| `write` lớn hơn grant thì gửi nốt khi được cấp, không cắt cụt | `a_write_bigger_than_the_grant_finishes_when_the_grant_arrives` |
| 1 MiB qua cả chồng protocol, đúng thứ tự byte | `one_megabyte_of_real_bytes_survives_the_whole_stack` |
| Burst record được ack ngay trong vòng lặp, không chờ tick | `runtime_tests::a_burst_of_records_buys_an_ack_before_the_tick` |
| Hàng đợi carrier chứa được mọi record mà ring phát ra | `runtime_tests::the_carrier_queue_holds_every_record_the_ring_can_issue` |
| Truyền lại đi hết backlog chứ không lặp lại đúng 64 record đầu | `runtime_tests::retransmit_walks_the_backlog_instead_of_replaying_its_front` |
| Record không mang dữ liệu không đóng băng điểm ack | `session::a_record_that_carries_nothing_does_not_freeze_the_ack_point`, `runtime_tests::a_padding_record_in_the_middle_does_not_freeze_our_acks` |
| Trần kho xếp lại nằm trong tracker giao của phiên | `runtime_tests::the_reorder_hold_fits_inside_the_delivery_tracker` |
| Mỗi carrier gọi đúng cổng node nêu, và thư viện tự phân giải | `mirage_client::dial::a_node_tries_each_carrier_on_the_port_it_named`, `loopback::a_node_dialled_by_name_reports_the_addresses_behind_it` |
| Installer chưa xác minh được chữ ký thì không vào `release/` | `xtask::release::an_unverifiable_installer_never_reaches_release_dir` |
| DATAGRAM đầy hàng đợi thì bỏ âm thầm, và test nói rõ điều đó | `transport/tests/datagram_loss.rs::a_full_send_queue_discards_without_reporting_it` |
| Trần của từng tầng đo riêng được (raw TCP / QUIC stream / TLS-TCP / datagram) | `mirage-client/tests/ceiling.rs` |
| 4 stream × 32 MiB qua đường hầm, đủ byte, cả hai carrier | `mirage-client/tests/throughput.rs::megabytes_per_second_through_the_tunnel` |
| Chuỗi thật ba tiến trình: sing-box → tunnel → mx-server, cả hai carrier | `svc/tests/singbox_end_to_end.rs::singbox_and_the_tunnel_move_bytes_together` |
| Config MIRAGE-X mà builder sinh ra thì sing-box 1.14 chấp nhận | `cargo xtask check-singbox` + `core/tests/mirage_config.rs` |
| Luồng bị reset/aborted nhả chỗ trong `max_streams`, không tích tụ cho tới hết trần | `mux::an_aborted_stream_frees_its_place_in_the_table`, `tunnel::refusing_a_peer_open_sends_open_err_and_leaves_the_id_in_reset` |
| `Window` tới muộn cho id đã retire thì bỏ đi, không thành lỗi mỗi frame | `mux::a_window_for_a_retired_stream_is_unknown_not_a_corruption`, `tunnel::a_window_that_arrives_after_the_teardown_is_dropped_not_an_error` |
| Dữ liệu cho relay đã chết thì đóng luồng ngay, không rơi im lặng | `tunnel::bytes_for_a_relay_that_is_gone_end_the_stream`, `tunnel::a_fin_for_a_relay_that_is_gone_ends_the_stream_too` |
| `OpenOk` không có người nhận thì peer được báo bằng `Rst` | `tunnel::an_open_whose_waiter_left_before_openok_is_reset_not_leaked` |
| Luồng chết giữa upload thì relay thoát, không quay vòng đốt CPU | `relay::a_stream_that_dies_mid_upload_ends_the_pump_instead_of_spinning`, `handle::a_closed_stream_is_terminal_not_merely_stalled` |
| Peer hết cấp window thì association UDP buông sau `UDP_IDLE`, cả phía client lẫn node | `udp::a_write_stalled_by_credit_gives_up_on_the_idle_clock` |
| `Open` bị từ chối (hết chỗ, sai nửa id) có `OpenErr` ngay thay vì 30 s im lặng | `tunnel::a_full_stream_table_answers_the_open_instead_of_ignoring_it`, `tunnel::an_open_using_our_own_id_space_is_answered_not_dropped` |
| Lời từ chối không đụng trạng thái địa phương — đoán id không cắt được luồng đang chạy | `tunnel::a_refusal_of_an_id_we_are_using_does_not_kill_our_stream` |
| Lượt mở bị từ chối nhả chỗ trong `max_streams` ở cả hai phía, kể cả khi frame không gói nổi | `tunnel::a_refused_open_frees_its_place_for_the_next_open`, `tunnel::an_open_that_does_not_fit_the_record_resolves_the_waiter` |
| Phát lại `Open` cho stream đang sống không bị tính là xin chỗ mới | `mux::a_retransmitted_open_does_not_need_a_new_place_in_the_table` |
| Một frame không gói được không lấy đi record của các stream khác, và được báo đúng bệnh | `mux::a_frame_that_cannot_be_encoded_stops_the_record_without_losing_the_rest`, `tunnel::a_refusal_with_no_message_still_leaves_the_outbox` |
| Phát lại `Open` không mua thêm một socket ra ngoài, và `OpenOk` mất thì được trả lời lại | `tunnel::a_retransmitted_open_is_answered_not_dialled_twice`, `tunnel::a_second_openok_for_the_same_stream_changes_nothing` |
| Tunnel chết là relay task thoát, socket được nhả, kể cả khi writer đang ngủ trên credit | `tunnel::a_relay_task_ends_when_the_tunnel_dies` |
| Dial về muộn hơn `Rst` thì không dựng lại luồng đã dỡ, socket thừa bị bỏ | `tunnel::a_dial_that_lands_after_the_peer_reset_does_not_resurrect_the_stream` |
| Carrier chết giữa phiên thì loop park và báo ra ngoài thay vì chết ngay, và khoản chờ có hạn | `runtime::a_dead_carrier_with_an_attach_key_parks_and_asks_for_a_standby`, `runtime::a_parked_carrier_gives_up_on_a_deadline_rather_than_forever` |
| Swap thành công tất toán cả tín hiệu "thiếu carrier" lẫn lý do chết đã ghi | `runtime::a_carrier_that_dies_mid_handshake_waits_for_the_switch` |
| Carrier QUIC chết giữa phiên thì tự đổi sang TCP, stream cũ trả đúng byte, supervisor tự dừng khi tunnel bị bỏ | `supervisor::a_session_whose_quic_carrier_dies_is_moved_onto_tcp_by_itself` |
| 1 MiB đang truyền thì carrier chết: resume + replay trả đủ byte, không mất phần đang bay | `supervisor::a_transfer_in_flight_survives_the_carrier_dying` |
| Failover lặp nhiều vòng không để lại slot phiên nào ở node | `supervisor::repeated_failovers_leave_nothing_behind` (soak: `cargo xtask soak --failover N`) |
| Chết hai lần trong một phiên: chặng hai đi transport còn sống, không quay lại cái vừa chết | `supervisor::a_second_death_dials_away_from_the_standby_not_back_to_the_first_carrier` |
| Một lượt quay số treo (nhận TCP rồi im lặng) vẫn bị cắt, và lượt cứu vẫn báo cạn thay vì chết trong bắt tay | `supervisor::a_standby_dial_that_never_answers_is_cut_so_the_rescue_still_ends` |
| Ngân sách cứu là *tổng* trên mọi lượt, và mỗi vé phải chừa chỗ bàn giao carrier, nên `with_max_attempts(n)` vẫn lọt trong grace | `failover::a_rescue_fits_inside_the_grace_whatever_its_attempt_count`, `failover::a_dial_cap_always_leaves_room_to_hand_the_carrier_over`, `failover::each_of_two_attempts_gets_a_usable_ticket` |
| Standby đi transport khác transport vừa chết, và địa chỉ vừa hỏng vẫn được thử (xuống cuối, không bị loại) | `mirage_client::dial::*` (bốn test `standby_order`) |

### Số đo được, không phải số suy ra

Loopback, một máy. Cột `release` là con số của bản dựng thật (`cargo test --release`, cùng
codegen với `xtask stage`); cột `dev` là con số của vòng test chạy mỗi lần sửa. Đơn vị MB/s, đọc
theo cột, không đọc theo dòng: mỗi tầng có trần riêng.

| Tầng | `dev` | `release` | Ghi chú |
|---|---|---|---|
| TCP loopback thô | 100 | 132 | trần của mọi thứ dưới đây |
| QUIC stream (không MIRAGE-X) | 78 | 178 | `ceiling.rs::quic_stream_carrier` |
| TLS 1.3 + PQ trên TCP, trần carrier | 58 | 71 | `tls_tcp_link_only` |
| QUIC DATAGRAM, trần carrier | 51 | 126 | `quic_datagram_link_only`, record 1098 B |
| Đường hầm, 1 stream | 39.8 · 42.2 | 65.0 · 55.4 | QUIC · TCP, qua hết mux + session + SOCKS5 |
| Đường hầm, 4 stream | 19.0–19.7 · 35.6–38.1 | 79.3 · 53.1 | thêm stream không làm tổng giảm ở bản release |
| Đường hầm, 8 stream | 19.2 · — | 96.3 · 56.3 | tổng vẫn tăng; trần là carrier, không phải vòng lặp |
| sing-box → đường hầm, 1 stream | 10–11 | 10.7–12.8 | `mixed` inbound relay trong userspace |
| sing-box → đường hầm, 4 stream | 42–45 | 46.5–48.5 | trần ở đây là sing-box, không phải đường hầm |

Hai hàng cuối là hàng đáng đọc nhất. Đường hầm tự nó chở 79–96 MB/s, nhưng xếp sing-box vào trước
nó thì chỉ còn 46–48, và một stream thì 11–13 — tức phần bị mất nằm ở inbound `mixed` relay trong
userspace của sing-box chứ không ở engine, và nó gần như không đổi giữa hai profile. Đó là trần kế
tiếp của sản phẩm, nằm ở lớp mà bản 2.0 đã chọn; đổi nó là đổi cấu trúc config, không phải đổi code
đường hầm.

Cột `dev` cũng là bài học: nhìn theo cột ấy thì bốn stream *chậm hơn* một stream, và tài liệu này
từng kết luận vòng dùng chung một task là trần. Đo lại ở `release` thì tổng không giảm theo số
stream, nên kết luận đó sai — con số của profile chưa tối ưu là chặn dưới của bản dựng thật, không
phải trần.

Ba con số từng là bug, không phải trần: ack chỉ phát theo tick 50 ms → 7.7 MB/s; TCP carrier
bật Nagle và tách hai lần ghi độ dài/record → 0.8 MB/s; hàng đợi gửi 8 MiB → 18.0 so với 19.6.
Cả ba đã sửa và đều có test giữ lại.

### Lỗi thứ tư: livelock truyền lại, tìm ra vì một test hay nhấp nháy

`one_megabyte_of_real_bytes_survives_the_whole_stack` fail từng đợt, không theo nhịp nào, và fail
theo kiểu không thể giải thích bằng mất dữ liệu: bên ghi đưa đủ 1 MiB vào đường hầm, bên đọc dừng ở
768.320 byte rồi im lặng vĩnh viễn. Gắn dấu vết vào vòng (`out`/`in`/`ack->`/`ack<-`/`retransmit`)
thì bức lộ ngay: trong 30 s cuối, **cả hai đầu** chỉ truyền lại đúng 64 sequence cũ và phía kia
trả về `Duplicate` — 15.356 record bị bỏ vì trùng, `apply_next` đứng nguyên (bên gửi: 432, bên
nhận: 586).

Cơ chế, và nó không phải lỗi QuIC hay mất gói:

- Ack là một *record*, nên nó cũng mang số thứ tự của chiều gửi — cái chiều đang có lỗ.
- Một record thất lạc ở sequence 586 khiến điểm liên tục của bên nhận đứng lại; mọi ack nó gửi
  sau đó (mang seq 587 trở lên) nằm kẹt trong kho xếp lại, không bao giờ được giao.
- Bên kia vì thế không bao giờ đẩy được sàn ring: sàn cũ là 427, `retransmit_batch` lấy 64 record
  **từ đầu**, tức 427..490 — những record mà bên nhận đã có từ lâu. Cái lỗ thật ở 586 thì không
  bao giờ tới lượt. Hai chiều cùng kẹt, kẹt vĩnh viễn, ring không tràn để mà báo lỗi.

Sửa: cửa sổ truyền lại có con chạy (`Connection::retransmit_cursor`), mỗi lần timeout đi tiếp
`RETRANSMIT_BATCH` record vào sâu trong ring, quét hết thì quay lại đầu; mọi ack tới nơi reset
về 0. Đường đổi carrier cũng dùng chung con chạy đó (`adopt` đặt nó ngay sau phần đã replay), nên
backlog 512 record của carrier chết được chuyển hết thay vì lặp lại 128 record đầu.
Không đổi format trên dây, không thêm message loại mới — hai đầu cũ vẫn nói chuyện được.

Sau sửa, đo lại bằng cách chạy thẳng binary test (bỏ qua cargo để không lẫn rebuild):
**15/15 vòng xanh**, mỗi vòng 4 test hết ~2,1 s; riêng test 1 MiB chậm nhất **1,08 s** trên 10
lần chạy. Binary cũ giữ lại từ lần build trước (`target\debug\deps\loopback-04b341904fb8c05d.exe`)
chạy cùng khung: **2/15 fail**, và mỗi lần fail là đúng **32,22 s** — tức hết hạn timeout chứ
không phải hết dữ liệu. Chênh lệch 30 s đó là chữ ký của kẹt sống, không phải của chậm.

Test giữ lại: `retransmit_walks_the_backlog_instead_of_replaying_its_front` — bỏ con chạy đi thì
nó fail ngay: `sau 5 lô mới chỉ truyền lại 65/129 record` — tức phần sâu hơn front của ring không
bao giờ đi lại, và lỗ thật thì không bao giờ được lấp. Đó là lý do nó tồn tại.

Dọn thêm một mìn cùng họ: `session_driver.rs` và `sink.rs` (884 LOC, 18 test) là bản
draft dẫn `Session` trước khi có `runtime.rs`, không ai gọi. Nó ack bằng **`highest_rx`** — sequence
lớn nhất đã nhận — thay vì điểm liên tục. Trên carrier không đảm bảo thứ tự, kiểu ack đó báo cho
bên kia rằng một lỗ đã được nhận, bên kia bỏ record lấp lỗ, và stream cụt trong im lặng với cả hai
đầu đều tin là truyền xong. Đó chính xác là bug mà `the_loop_does_not_acknowledge_past_a_hole` đang
chặn. Xoá cả hai module, ghi lý do vào doc của `lib.rs` để không ai dựng lại.

Cùng lúc sửa một mìn tiềm án khác: `Kind::Probe`/`Kind::Padding` chiếm một sequence nhưng
`Contiguous` từ chối nhận nó, trong khi vòng lặp *có* tiêu thụ sequence đó. Không ai phát hai
kind này từ tunnel nên chưa nổ, nhưng chỉ cần một ai đó bật đệm keepalive là điểm ack đóng băng
vĩnh viễn và phiên chết vì `Overrun` — sai ở đâu cả hai đầu đều không thấy. Giờ hai kind đó được
tính là "xong" trong `Contiguous`, còn `stats().records_delivered` vẫn chỉ đếm dữ liệu thật.
Bằng chứng rằng test đó có tác dụng: bỏ `contiguous.accept()` ở nhánh `Padding` một dòng,
`a_padding_record_in_the_middle_does_not_freeze_our_acks` fail ngay với
`left: Ack { through: 0 }` / `right: Ack { through: 2 }` — ack đứng hẳn ở record đầu tiên, đúng
cái cơ chế vừa giết tunnel ở trên.

Còn một giới hạn thật, nay đã sửa, và nó đáng ghi lại vì cách sửa không hiển nhiên: record
**giao được** và record **tới được** là hai chuyện khác nhau. `Session::receive` chỉ biết cái
sau — nó kiểm session/epoch/replay rồi trả payload, không nhìn vào trong. Việc payload có phải
mux frame hợp lệ hay không là của vòng lặp. Bản trước lấy `session.delivered_through()` làm mốc
ack, nên một record có header đúng mà payload không parse được vẫn được ack: peer xoá nó khỏi
ring, stream phía trên ngắn đúng một record và không lớp nào báo lỗi.

Giờ vòng lặp giữ mốc riêng `apply_next`, chỉ nhích khi payload đã vào stream thật, và `ack`
cùng `last_rx` của attach đều đọc mốc đó. Ca xấu nhất là record hỏng: bản truyền lại mang
**byte y nguyên**, nên sequence đó không bao giờ chữa được. Chỗ này bản trước viết sai - nó
bảo tunnel "chết lớn tiếng" bằng `Overrun` → `SendFailed`, nhưng `flush` lại tự bóp theo
`send_capacity`, nên ring **không bao giờ** tràn: tunnel chỉ treo, carrier vẫn xanh, và
daemon phải chờ ba lần probe (~18 s) mới gọi đó là "mất kết nối" chung chung. Giờ có
`HOLE_TIMEOUT` 6 s (tầm ba vòng đầy ring của peer, mỗi vòng 8 nhịp quét ≥ 200 ms): quá hạn thì loop
trả `StopReason::Stalled { at }`, một biến thể riêng để daemon báo đúng là *luồng record từ
peer* hỏng chứ không phải phía ta gửi hỏng hay carrier chết. Nhịp quét giờ lấy từ RTT đo được
(`rtt.rs`, xem mục đuôi trễ ở §10), nên trên đường 250 ms mỗi vòng dài hơn và mốc 6 s tới trước cả
ba vòng — chấp nhận được: thà kết luận sớm trên đường chậm còn hơn chờ một cái lỗ không bao giờ
lành. Lúc đang đổi carrier thì đồng hồ
được đặt lại, vì swap cố ý ngừng record flow trong lúc chứng minh đường mới. Hai mươi lăm
giây chờ một kết luận đã biết là sai, còn tệ hơn một câu báo lỗi đúng.

Cùng lúc bịt một đường rò mà test mới lôi ra: replay window của session nhớ *sequence đã thấy*,
không phải *payload đã dùng*. Nên bản sao của record hỏng quay lại dưới dạng `Duplicate` và
nhánh cũ tiêu luôn sequence — đúng cái "ack nói dối" vừa bỏ. Giờ `Duplicate` của một sequence
mà vòng lặp chưa áp được bị coi là `Hole`, không phải `Consumed`.

Một thay đổi nhỏ đi kèm: record có `session_id` lạ bị `admit` loại ngay từ header, trước khi nó
kịp chiếm một slot trong cửa sổ xếp lại. Trước đây một kẻ gửi sequence lớn tuỳ ý có thể đẩy
record xếp-lại thật của ta ra khỏi `REORDER_LIMIT`, tức làm mất dữ liệu thật — đúng loại lỗi
mà cả module này tồn tại để chặn.

Hai chỗ nữa lộ ra khi làm cho lỗi đó thành thật. Thứ nhất, **chỉ `apply_next` mới là lỗ**:
record cũ mang epoch trước, hoặc payload không parse, cũng trả về `Applied::Hole`, nhưng mốc
áp đã đi qua nó rồi — không có gì để chờ. Bản đầu của `note_hole` ghi nhận cả những cái đó,
nên sau một lần rekey (record epoch cũ vẫn đang bay) đồng hồ đếm ngược trên một sequence
không bao giờ tới nữa, và 6 giây sau một tunnel hoàn toàn khỏe bị báo là kẹt. Thứ hai, lúc
`carrier_dead` thì đồng hồ **không** được đếm: swap cố ý ngừng record flow và peer không có
đường nào để gửi lại, nên thời gian đó không phải bằng chứng gì; `adopt` đặt lại mốc khi
carrier mới thật sự lên.

Phía daemon cũng đổi theo: `Tunnel` giữ lý do loop dừng trong một ô chia sẻ (`stop_reason()`,
vì `JoinHandle` chỉ await được một lần), và `check_engine_exit` phân biệt `Stalled` với
"mất kết nối" — người dùng không nên bị đẩy đi kiểm tra mạng cho một lỗi mà mọi carrier vẫn
trả lời bình thường.

Còn một lỗi nữa, loại chỉ lộ ra khi thử dừng tunnel thật: **`Tunnel::shutdown` không dừng loop**.
Thêm một kiểu chết mà không tín hiệu nào ở trên nhìn thấy: **đường truyền im lặng**. NAT và
CGNAT xoá bản ghi của một kết nối không có lưu lượng, và chúng làm thế mà không gửi RST cho
đầu nào. Từ trong loop, carrier vẫn hoàn hảo: `write_one` trả `Ok` vì bytes chỉ tới buffer của
socket, không có lỗ vì chẳng có record nào để mà thiếu, `recv` không bao giờ báo lỗi. Tunnel
không chết — nó tối. Gói đầu tiên sau một phút yên tĩnh là gói treo, và daemon chỉ biết được
qua probe (~18 s) rồi gọi đó là "mất kết nối" chung chung.

`Kind::Padding` tồn tại đúng cho việc này và `Padder` đã có sẵn `TrafficClass::Idle`, nhưng
**chưa ai từng phát một record keepalive nào**: tìm trong `crates/*/src` không có lời gọi
`issue_padded(Kind::Padding, ...)` nào ngoài file test. Carrier QUIC sống được là nhờ quinn tự
gửi padding frame mỗi 15 s (`transport()` đặt `keep_alive_interval`), còn TLS/TCP — con đường
tồn tại chính cho mạng chặn UDP — thì không có gì cả, nên cái fall-back lại là cái dễ đứt nhất.

Bây giờ loop tự chọc khi im lặng (`runtime.rs`):

| Hẳng số | Tác dụng |
|---|---|
| `KEEPALIVE_AFTER` | 20 s không nhận gì → phát một record `Padding` |
| `KEEPALIVE_JITTER` | cộng 0–5 s cho mỗi kỳ, để kỳ poke không thành đèn hiệu |
| `KEEPALIVE_SILENCE` | 100 s không nhận gì, với poke đã đi vài lần → `StopReason::Silent` |

Hai chi tiết không ngẫu nhiên. Deadline **chỉ** bị đẩy bởi record *đến*, chưa bao giờ bởi record
*đi*: một luồng upload đều đặn vẫn cần bằng chứng rằng phía bên kia còn trả lời, trong khi
download thì tự lưu lượng của nó đã nuôi middlebox. Và record là `Padding` rỗng được độn lên
bucket (64–67 byte payload, tức 88–91 byte trên dây) chứ không phải 24 byte header trần — peer
tính nó vào điểm liên tục nên nợ đúng một ack, biến poke thành vòng round trip thật thay vì một
chiều viết vào khoảng không. Cũng vì poke đi qua `issue_padded` nên nó nằm trong ring truyền lại:
một lần lạc trên carrier datagram không đẩy tunnel vào vùng bị xử chết.

Xử án đặt sau xử lỗ có chủ đích. `HOLE_TIMEOUT` (6 s) cụ thể hơn và đến trước nhiều; `Silent`
phần còn lại — carrier vẫn nhận write, không lỗi, và không giao gì tới. Đổi carrier thì cả hai
đồng hồ chạy lại trong `adopt`: carrier mới chưa kịp chứng minh mình nên không thể bị tính chỗ
im lặng của carrier cũ, và thiếu dòng đó thì một tunnel vừa failover sau một phút ngồi không bị
xử chết ngay tick đầu tiên. `runtime_tests` giữ từng mảnh: `a_quiet_tunnel_pokes_the_path_with_a_padding_record`,
`keepalive_periods_are_not_a_fixed_beacon` (kỳ và cỡ đều phải dao động),
`a_tunnel_that_hears_from_the_peer_is_never_declared_dead`,
`a_carrier_that_stops_answering_ends_the_tunnel_as_silent`, `a_carrier_switch_restarts_the_silence_clock`.

Phía daemon, `Silent` là một câu riêng trong `stopped_reason` chứ không rơi vào "mất kết nối":
"không nhận được gì trong N giây dù vẫn gửi được" là thứ người vận hành đọc ra hướng xử lý khác
(có thiết bị giữa đường), và đó cũng chính là tín hiệu mà supervisor M4 cần để quyết định đổi
carrier thay vì nối lại từ đầu.

Comment cũ nói drop `LoopSenders` là loop thấy `recv()` trả `None` rồi thoát. Điều đó không
xảy ra, vì `Connection` giữ bản sao của chính hai channel đó (`connect` và `handshakes`), còn
`to_tunnel` thì stream nào cũng giữ. Nên khi chủ bỏ đi, không channel nào đóng, loop sống tiếp
với carrier QUIC vẫn mở — và `shutdown` trả về sau 500 ms timeout như thể đã dọn xong. Test
`the_daemon_facing_api_proxies_and_releases_its_port` vẫn xanh chỉ vì nó kiểm cổng SOCKS5,
thứ `accept_task.abort()` giải phóng; kết nối QUIC thì rò.

Cách sửa là thêm một channel `stop` riêng, chỉ chủ giữ và loop **không** clone vào mình —
đó là toàn bộ cơ chế. `None` trên channel đó chỉ có một nghĩa: mọi chủ đã bỏ đi. `shutdown`
gửi tín hiệu, chờ 500 ms cho loop flush nốt ack, rồi `abort()` nếu nó vẫn kẹt trong một lần
ghi carrier không có trả lời; trước đây nhánh timeout chỉ ghi log rồi bỏ `JoinHandle`, mà drop
`JoinHandle` chỉ *detach* task chứ không dừng nó.

Điều này sửa luôn hai test cũ đang dựa vào chỗ rò: chúng lấy `.open` rồi để phần còn lại của
`LoopSenders` rơi, tức là tự tắt tunnel giữa chừng. Giờ chúng giữ cả bộ handle.

Khi chủ đế là daemon, `Tunnel` còn có `Drop`: hủy cả hai task. Daemon giữ tunnel trong một
connect flow có thể bị lệnh sau hủy, và hủy flow là drop nó mà không qua bước teardown. Nếu chỉ
detach `accept_task`, cổng SOCKS5 sẽ bị giữ đến khi process thoát, và lần kết nối lại sẽ hỏng
với "address in use" vào một tunnel không còn tồn tại. `shutdown()` vẫn là đường tử tế - hỏi
loop rồi chờ 500 ms - còn `Drop` chỉ `abort` được. Bind SOCKS5 cũng chuyển lên trước cả hai
`spawn`, nên cổng đang bị chiếm làm `start` hỏng trước khi trả một QUIC handshake.

Một lần dừng theo ý chủ phải có lý do riêng, không phải `CarrierClosed`. Trước đó daemon
đọc mọi lần loop kết thúc là "mất kết nối", nên bấm Stop thì người dùng nhận lỗi và retry
policy quay số lại đúng cái VPN vừa ngắt. `StopReason::Shutdown` (đặt ở nhánh `stop`) đi cùng
đường thoát nhưng khác câu chuyện; `stopped_reason` giờ nhận `Option<&StopReason>` chứ không
nhận một `stalled_at` đã lọc sẵn, vì thứ tự ưu tiên *chính là* logic (tunnel kẹt mà sing-box
cũng chết thì vẫn là kẹt; dừng theo yêu cầu thì không bao giờ là lỗi). Nó trả `Option<String>`,
và `None` là câu trả lời đúng cho một lần dừng chủ động. Cùng lúc đó `StopReason::NoStreams`
bị xoá: không ai tạo ra nó, và nếu có thì nó sai — cả SOCKS5 proxy lẫn phiên phía server đều
phải sống khi số stream đang mở bằng 0.

Chỗ này cũng sửa hai câu docs nói sai về registry. Không có TTL nào cho entry resume: cái
giải phóng nó là loop phía server kết thúc (`mx_server::new_session` gọi `registry.remove`
khi `conn.run` trả về), tức là khi carrier đóng. Và probe `test-profile` cho node `mirage://`
không gửi record nào, nên `mx-server` dừng ở `HELLO_TIMEOUT` mà không tạo entry — nó tốn một
accept task ngắn, không tốn chỗ trong registry.

Registry đánh `session_id` phía server cũng có một lỗi thật, loại chỉ lộ ra khi một client
kết nối lại nhanh hơn tốc độ dọn dẹp của loop cũ. `add` thay entry cũ bằng entry mới (đúng,
vì id là của client), nhưng nó trả `false` như thể "id đã bị chiếm", nên log nói phiên
mới *không resume được* — trong khi nó vừa tiếp quản id. Tệ hơn nữa, `remove(session_id)`
chạy vô điều kiện: loop cũ kết thúc sẽ xoá entry của phiên mới, và client mới mất resume
suốt đời mà không có gì trong log nói vậy.

Cách sửa là chủ quyền sở hữu tường minh. `add` trả `Registered { session_id, owner,
replaced }`, `remove` chỉ xoá khi token vẫn là chủ của entry. Một lần tiếp quản là hành vi
bình thường của reconnect nhanh, không phải va chạm; `replaced` chỉ để nói thẳng điều đó.

Ba test khoá: tiếp quản không bị từ chối, teardown của loop cũ không xoá được phiên mới
(đã kiểm ngược: bỏ kiểm tra owner thì test fail), và chủ của entry vẫn xoá được entry của
chính nó — nếu không thì mỗi phiên kết thúc lại rò một slot trong registry.

Vòng truyền lại có một chỗ hở ở đúng ranh giới lô. `retransmit_cursor` tăng thêm
`RETRANSMIT_BATCH` mỗi lần một lô đầy, nên khi backlog là bội số đúng của lô, lần chạy đầy
cuối cùng đẩy con trỏ tới đúng chỉ số *quá cuối* (`len == unacked`). Lần quá hạn sau đọc ở
đó, được lô rỗng, và rơi vào nhánh "không còn gì đang chờ": `retransmit_at = None`.

Từ đó timer tắt trong khi cả ring vẫn chưa được ack. `note_issued` chỉ bật lại timer khi
ring *trước đó* rỗng, nên record mới cũng không cứu được - mà một bên gửi đang kẹt credit
thì không phát record mới nào cả. Đây đúng là livelock mà con trỏ được thêm vào để chữa,
chỉ đến từ phía ngược lại: ring đầy, không ack, và không bao giờ truyền lại nữa.

Sửa bằng một lần quấn về đầu ring khi lô rỗng mà con trỏ khác 0, rồi lấy lô ở vị trí 0.
Nhánh "không còn gì" chỉ còn đúng nghĩa khi ring thật sự rỗng (hoặc con trỏ đã ở 0 và vẫn
rỗng), lúc đó tắt timer mới đúng.

Test `a_backlog_that_fills_a_batch_exactly_does_not_stop_the_timer` dựng backlog đúng bội
số lô, chạy một lần quá hạn để con trỏ tới cuối, rồi lần thứ hai phải còn gửi lại và timer
phải còn bật. Đã kiểm ngược: bỏ nhánh quấn thì nó fail với "backlog còn 64 record chưa ack
mà lần quá hạn này không gửi lại gì".

Lần chuyển carrier cũng có cùng lỗi đếm, ở dạng nhẹ hơn. `adopt` replay backlog lên
carrier mới rồi để phần còn lại cho timer truyền lại, và đặt con trỏ ở chỗ replay dừng. Khi
replay phủ *toàn bộ* backlog thì không có "phần còn lại" nào, nên con trỏ bằng đúng độ dài
backlog — quá cuối một bước. Lần quá hạn đầu tiên vì thế đọc được lô rỗng, quấn về đầu, và
gửi lại toàn bộ backlog lần thứ hai. Với dwell 3 s và backlog nhỏ, đó là phần lớn lưu lượng
trên carrier mới, không phải chuyện chỉ ảnh hưởng hiệu năng biên.

Sửa: khi replay phủ hết backlog thì đặt con trỏ về 0 thay vì bằng độ dài. Nhánh quấn trong
`on_tick` vẫn giữ nguyên làm lưới cho các trường hợp con trỏ lạc (ring bị `adopt_epoch` xoá,
backlog co lại vì ack).

Test `a_replay_that_covers_the_whole_backlog_does_not_queue_it_a_second_time` gọi thẳng
`adopt` với backlog nhỏ hơn một lô replay, và đòi con trỏ về 0. Đã kiểm ngược: bỏ điều kiện
thì nó fail ngay ở khẳng định con trỏ phải ở đầu.

### Rekey làm nghẽn tunnel (tìm ở lớp `session`)

`Session::adopt_epoch` xử lý rekey bằng cách xoá ring (`ring.clear()`) — đúng, vì ack của
epoch cũ không bao giờ tới nữa. Nhưng rekey **khởi động lại cả hai bộ đếm sequence ở 0**, và
ba mẩu trạng thái còn lại đều đánh chỉ số theo số của epoch cũ nên không được dọn:

* `SendRing` giữ `next` (qua `clear`), nên record 0 của epoch mới rơi vào nhánh
  `seq < base` của `push`: hàm trả `Ok` nhưng **không giữ bytes**. Record đó gửi đi được,
  nhưng khi carrier chết thì không có gì để truyền lại — mất đúng bản ghi đầu tiên.
* `ReplayWindow` giữ `high` và bitfield, nên record 0 của epoch mới bị phân loại là
  `Duplicate` (hoặc `TooOld`) và bị bỏ. Không byte nào của epoch mới được giao.
* `Contiguous` giữ `delivered`, nên điểm liên tục — chính con số được đem đi ack — không bao
  giờ nhích lên nữa, ring của peer đầy dần rồi chết vì `Overrun` dù đường truyền không mất gì.

Nói cách khác: một lần rekey biến tunnel thành đứng im, im lặng, không lỗi ở đâu cả. Đây là
lỗi tiềm ẩn — hiện chưa có caller production nào gọi `adopt_epoch` (rekey M3 chưa làm), nên
nó chưa bắn. Sửa ở đúng nơi giữ trạng thái: thêm `SendRing::reset`, `ReplayWindow::reset`,
`Contiguous::reset` (đặt lại về 0, khác `clear` — `clear` giữ `next` cho teardown), và gọi cả
ba trong nhánh `Adopted::Advanced`. Việc reset là một phần của việc nhận epoch mới, không
phải nghĩa vụ của caller.

Test `a_rekey_restarts_the_receiver_not_only_the_sender` và
`a_record_issued_after_a_rekey_is_retained_for_retransmit` dựng đúng hình dạng đó. Đã kiểm
ngược: bỏ phần reset thì bản release fail với `record của epoch mới bị chặn: Ignored { seq: 0,
reason: Duplicate }`, còn bản debug chết ngay ở `debug_assert_eq!` "sequence phải liên tục"
trong `SendRing::push`.

### `third-party --download` không khôi phục được gói nào (tìm ở `xtask`)

Đường release trong README ghi `cargo xtask third-party && cargo xtask stage --release &&
cargo xtask installer`. Bước đầu tiên đó **hỏng trên mọi máy chưa có `dist/`**: nó tải file
về, băm cả file vừa tải rồi so với pin, và pin không phải là hash của file vừa tải.

Nguyên nhân: hai trong bốn redistributable được phát hành dưới dạng `.zip`, còn
`dist/` chỉ nhận **thành viên** bên trong - `sing-box.exe` và `libcronet.dll` cùng nằm
trong `sing-box-1.14.0-windows-amd64.zip`, `wintun.dll` nằm trong
`wintun/bin/amd64/` của `wintun-0.14.1.zip`. Pin đúng là hash của thành viên (đó mới là
thứ được stage và được ký), nhưng mã tải chỉ biết tải `download_url` rồi băm nguyên nó,
và `source_artifact` thì không có ai đọc. Nên:

* `sing-box`, `libcronet`, `Wintun` - cả ba đều không tải được. Đây là toàn bộ những gì
  một bản clone sạch cần để chạy `stage`; `wireguard-amd64-1.1.msi` là file rời nên
  không bị ảnh hưởng, làm lỗi trông như "chỉ một gói hỏng".
* Không có test nào chạm vào nhánh tải, nên lỗi chỉ lộ ra khi ai đó build trên máy mới -
  đúng lúc tệ nhất.

Cùng lúc lộ ra một pin sai thật: mục `libcronet` khai `1.14.0` nhưng hash
`C7434CFA…D3C51EC69E2` là của DLL trong `sing-box-1.13.16`. DLL 1.14.0 là
`EEE74104…74DBFDAEB` (9 528 832 byte so với 9 389 056). Đã đối chiếu bằng cách tải cả
hai bản phát hành và băm thành viên, nên con số không phải suy đoán.

Sửa: manifest có thêm `archive_member` (đường dẫn của file **bên trong** archive), và
nhánh tải bóc đúng thành viên đó ra file tạm rồi mới băm - vẫn kiểm tra hash **trước khi**
đặt vào `dist/`, vẫn xoá file dở khi lệch. Đường không-archive giữ nguyên. Kèm theo:

* `download_url` được thêm cho `sing-box`/`libcronet` (trước đó chỉ có `source`), vì
  không có URL thì `ensure_all` chỉ báo "không có download_url" chứ không tải được.
* Cả hai lượt tải (archive và thành viên) đều có trần kích thước và dùng `take(limit+1)`
  thay vì tin `Content-Length`, nên một URL sai không ghi được hàng trăm MB xuống đĩa
  trước khi hash báo lỗi.
* Tên thành viên được so theo từng thành phần (bỏ `./`, đổi `\` thành `/`, không phân
  biệt hoa thường), để manifest không phụ thuộc cách viết của người viết nó.

Test: `the_pinned_member_is_what_the_hash_covers` (hash thành viên khác hash archive, và
pin phải trỏ vào thành viên), `a_member_name_is_matched_by_its_components`,
`a_missing_member_fails_without_writing_the_target`,
`a_downloaded_archive_lands_its_member_and_no_archive` (chạy trọn `download_verified` qua
một HTTP server loopback thật, và khẳng định không còn file rác cạnh artifact),
`a_member_that_does_not_match_the_pin_leaves_nothing_behind`. Đã kiểm ngược bằng cách
chạy lại đường cũ: `SHA256 lệch sau khi tải …wintun-0.14.1.zip: cần E5DA8447…, có
07c25618…` - đúng thông báo mà người dùng gặp. Sau khi sửa, xoá cả bốn file rồi chạy
`cargo xtask third-party --download` khôi phục đủ bốn, hash khớp pin.

### Hai lỗ hổng cùng một chỗ: chứng chỉ pin (tìm ở `mirage-client` + `transport`)

`Profile::Url` mang `cert=` từ server danh sách node, từ file cấu hình, hoặc từ đường
dẫn người dùng dán vào. Hai thứ đã sai ở đúng chuỗi đó:

1. **Không pin vẫn nối.** `client_config(None)` rơi vào nhánh `client_config_insecure_for_tests`,
   tức rustls không có gì để so sánh: máy nào trả lời bắt tay trước là máy được tin, và máy đó
   đứng ở giữa toàn bộ lưu lượng. Kẻ tấn công chỉ cần chặn `cert=` (sửa một ký tự base64, hoặc
   gỡ tham số khỏi link chia sẻ) là biến tunnel đã xác thực thành một phiên không xác thực, trong
   khi log chỉ có một dòng `warn` mà không ai mở. `TunnelConfig::open` giờ từ chối quay số **trước
   khi phân giải tên**: không `pin` thì phải gọi tường minh `trust_any_certificate()`, và chỉ
   `mirage-client` binary (dụng cụ đo) cùng các test loopback đặt cờ đó. Daemon không đặt, nên
   `mirage://host:443` thiếu `cert=` chết với lỗi nêu tên node, thay vì chạy.
2. **Pin rác thì panic.** `client_config_pinned` gọi `roots.add(cert).expect(...)`.
   `decode_cert` chỉ kiểm tra byte đầu là `0x30` và độ dài ≥ 64, nên một blob bắt đầu bằng `0x30`
   (fingerprint bị dán nhầm, DER bị cắt, chuỗi PEM, cert có thuật toán webpki không hỗ trợ) chui
   qua được parser và nổ ở bước dựng config. Mà `connect()` được `await` ngay trên actor loop
   của service (`svc/src/main.rs` `block_on(manager::run(...))`), nên panic lấy luôn cả process
   — remote crash daemon bằng một danh sách node bị chiếm. Hàm giờ trả
   `Result<ClientConfig, LinkError>` với `Malformed { reason: "chứng chỉ pin không hợp lệ: …" }`,
   và `client_config` của thư viện nổi lỗi đó lên `open()`.

Test: `an_unparsable_pin_is_an_error_not_a_panic` (`transport::tls`),
`a_config_without_a_pin_refuses_to_dial`, `a_pin_that_is_not_a_certificate_reports_instead_of_panicking`,
`refusing_an_unpinned_dial_happens_before_any_network_work` (`mirage-client`),
`a_node_without_a_pin_is_never_dialled` (`svc`, đi hết chuỗi `parse_mirage_link` → `mirage_dial` →
`Tunnel::start`). Kiểm ngược: bỏ gate trong `open()` thì ba test đầu tiên đỏ; bỏ `?` trong
`client_config` thì test pin rác đỏ.

### Nút MIRAGE-X không import được, và hai chỗ đệm làm hỏng ack (tìm ở `svc` + `wire` + `session`)

Năm thứ, cùng một vùng code, hai trong số đó người dùng chạm được ngay hôm nay.

**1. `ImportProfile` từ chối chính định dạng link của sản phẩm.** `import_profile` gọi
`parse_share_link` cho *mọi* link dán vào, và parser đó trả `BuildError::MirageNotOutbound`
cho `mirage://` — đúng thiết kế, vì node tunnel không có outbound sing-box nào để dựng.
Nhưng profile được lưu lại **chính là sợi link thô**, và daemon tự quay số từ nó
(`mirage_dial` → `Tunnel::start`), nên không có lý do gì bắt nó đi qua parser của sing-box.
Kết quả: dán link node MIRAGE-X → một dòng lỗi, không có profile, không có node. Lỗi sống,
và nó sống lâu vì `import_profile` là method của `Manager`: muốn test phải có `Store`,
device identity và `ApiClient`, tức không unit test nào chạm tới được. Phần quyết định giờ
là hàm thuần `profile_for_import(url, existing)`, rẽ nhánh theo `Protocol::from_scheme`.
Cùng chỗ đó, link **thiếu `cert=` bị từ chối ngay khi import**: từ mục pin ở trên, dial gate
không bắt tay khi chưa pin, nên sợi link đó không bao giờ lên đường hầm được; lưu nó vào
danh sách là đổi một tham số thiếu thành một node retry vô hạn với lỗi ở tầng tunnel mà
không ai đọc. `mirage://` cũng nhận `#HN-04` làm nhãn khi link không có `name=` (parser
percent-decode), `name=` vẫn thắng vì là trường có cấu trúc; share-link cũ đổi một byte nào
về cách lấy nhãn.

**2. Đệm record `Control` làm mất ack.** `issue_padded(Kind::Control, ..)` cộng zero-fill vào
sau message, đầu kia `Control::decode` gặp thừa byte nào cũng trả `TrailingBytes` — tức mỗi
ack được đệm là một ack bỏ, `ring` của bên gửi không bao giờ hạ floor, và tunnel chết vì
`Overrun`/`Stalled` trên một đường truyền không mất gói. `pad.rs` thì doc nói "control luôn
được đệm", và `pad_control: true` là **mặc định**. Không nổ hôm nay chỉ vì hai đường gửi đều
không đi qua `issue_padded`: engine trả ack bằng `issue()` (không đệm), còn resume record thì
dựng ngoài session (`resume::seal_attach`). Sửa để cái knob đó dùng được: `Control::message_len`
tính độ dài message từ đúng tag của nó, và `Session::receive` cắt payload tới đó khi header
báo `PADDED`; doc của `TrafficClass::Control`/`pad_control` viết lại cho khớp thực tế (đệm
được, cái thiếu là bên gửi).

**3. Record rỗng tiêu một sequence number.** Keepalive mục #16 là
`issue_padded(Kind::Padding, b"", Idle, ..)`. Với `PadPolicy{ pad_idle: false, .. }` thì
`padded_len` trả đúng độ dài thật = 0, và `frame::decode_one` từ chối payload rỗng cho mọi
kind trừ `Control`/`Probe`: record vẫn được gửi, vẫn mang sequence, nhưng bên nhận không bao
giờ apply — điểm ack dừng tại đó, y hệt cái chết ở mục 2, chỉ khác là mình tự phát ra. Không
sống hôm nay vì default là `pad_idle: true` (bucket ≥ 64 byte). Sửa cả hai đầu: `issue_inner`
trả `SessionError::EmptyPayload(kind)` **trước khi** tiêu sequence, còn `issue_padded` thì nâng
lên 1 byte — một keepalive 1 byte vẫn là keepalive, từ chối nó mới là mất poke.

**4. `padded_len` chia cho 0 ở `jitter_max = 255`.** `jitter % (self.policy.jitter_max + 1)` là
số học `u8`: debug panic, release wrap quanh 0 rồi chia cho 0. `PadPolicy::validate()` đã chặn
chính sách đó nên đây là bug của một đường không đi qua validate; ép rộng ra `u16` trước khi
cộng để không còn trường hợp nào.

**5. `Attach::request` khai một cửa sổ không có thật.** Constructor ba tham số đặt sẵn
`recv_window = MAX_RECV_WINDOW` (1<<20) và `last_rx_seq = 0`, ai dùng phải nhớ ghi đè. Engine
thì ghi đè đúng (`Connection::attach_position` lấy `replay_window` thật = 4096), nhưng một lần
quên là bảo bên kia replay vào vùng mà replay filter của mình không còn nhận ra bản trùng —
ứng dụng nhận double. Cả hai giá trị giờ là tham số bắt buộc, và `request` clamp vào
`[1, MAX_RECV_WINDOW]`.

Test: `a_mirage_link_imports_as_a_profile`, `the_links_own_label_survives_import`,
`a_link_without_a_pin_is_refused_at_import`, `a_share_link_still_imports_and_garbage_still_does_not`
(`svc`), `a_fragment_labels_the_link_when_name_is_absent` (`core::mirage`),
`a_padded_control_record_still_delivers_its_message`,
`a_keepalive_is_still_a_legal_record_when_its_class_is_not_padded`,
`an_empty_record_is_refused_without_consuming_a_sequence` (`session`),
`a_message_len_is_the_length_the_encoder_makes`,
`a_truncated_or_unknown_message_has_no_length` (`wire::ctrl`). Kiểm ngược: bỏ đoạn cắt payload
trong `Session::receive` thì test padded-control đỏ; bỏ `max(1)` trong `issue_padded` thì test
keepalive đỏ; giữ constructor `Attach::request` ba tham số thì không build được.

### Thoại không có đường UDP qua tunnel (lấp ở `socks5` + `mux` + `engine` + `mirage-client`)

§11 để việc này là "chọn một": làm thật, hoặc nói thật với người dùng rằng thoại ra ngoài bằng
IP gốc. Đã làm thật — một sản phẩm chống chặn mà để lộ IP thật của người dùng cho STUN server thì
tự phủ mục đích của chính nó.

Bốn mảnh, ở bốn crate, vì mỗi mảnh sửa một hợp đồng khác nhau:

* **`mirage-socks5`** có `parse_datagram` / `datagram_bytes` / `reply_to`. Header của một
  datagram mở đầu bằng `00`, không phải `05` (RFC 1928 §7): hai cái đọc nhầm vào nhau là relay
  nhận gói rồi thải trong im lặng, không có lỗi nào để mà thấy. `reply_to` là bắt buộc chứ không
  phải tiện tay — `reply_bytes` trả `0.0.0.0:0`, đúng với `CONNECT` và vô dụng với
  `UDP ASSOCIATE`, vì client cần biết cổng relay để ném gói vào.
* **`mirage-mux`** có `Kind::OpenUdp = 7`, payload y hệt `Open`. Tách kind chứ không nhét cờ vào
  payload hay bày ra ATYP mới: `Target` gọi tên một địa chỉ chứ không gọi tên một giao vận, và
  server cũ gặp ATYP lạ sẽ báo cả request hỏng, còn gặp kind lạ thì chỉ từ chối đúng luồng đó.
  `is_control` giống `Open` — association rơi sang đường DATAGRAM mất gói thì phía relay ngồi chờ
  một `OpenOk` không bao giờ tới.
* **`mirage-engine`** có `udp.rs`: mỗi datagram mang theo độ dài 2 byte của chính nó. Một mux
  stream là ống byte, không giữ ranh giới gói; pump mà chuyển nguyên những gì `read()` trả thì
  hai gói STUN của app sang origin thành một gói hỏng. Buffer ráp lại nằm trong `DgramStream` chứ
  không nằm trong `Future` của `next()`, vì pump `select!` với socket và `select!` huỷ bên thua:
  một future đang giữ dở nửa gói mà bị huỷ thì gói đó mất không dấu vết.
* **`mirage-client`** phục vụ `UDP ASSOCIATE` thay vì từ chối. Một association chở nhiều đích
  (một socket của trình duyệt nói chuyện với cả DNS lẫn QUIC), nên bảng tra theo
  *(nguồn, đích)* chứ không theo nguồn — key theo nguồn thôi thì browser sẽ nhận câu trả lời STUN
  ngay trong resolver của nó. Phía server **nối** socket tới đích chứ không bind suông: socket chưa
  nối nhận trả lời từ bất kỳ ai, tức cái tunnel biến thành công cụ khuếch đại cho gói có source giả.

Phía server không có code riêng. `ConnectResult::UdpOk` và `spawn_udp` nằm trong `Connection` mà
`mx-server` lẫn daemon dùng chung, nên daemon có nguyên liệu UDP mà không đổi dòng nào — chỗ duy
nhất nó chạm tới là `serve_socks`. Config sing-box cũng không đổi: `check` từ chối field `udp`
trên outbound `socks` (`json: unknown field "udp"`), nghĩa là sing-box luôn thử UDP ASSOCIATE khi
route bắt gặp kết nối UDP, và địa chỉ relay nó dùng lấy từ reply — cái mà `reply_to` giờ trả đúng.

Kiểm chứng bằng test, không bằng mô tả: `crates/mirage-client/tests/udp.rs` có chín case, gồm ba
gói khác kích thước (1 / 1400 / 40 byte) phải về thành đúng ba gói không dính không cắt, hai đích
trên cùng một association không lẫn nhau, origin câm không được làm chết các flow sau, ba header
hỏng phải bị thải mà association vẫn sống, gói từ host khác gửi tới địa chỉ socket phía server phải
không được relay (đó là toàn bộ tác dụng của `connect`), và đóng control connection thì relay phải
chết theo — UDP không có message đóng, nên EOF của connection TCP là tín hiệu duy nhất rằng app đã
thôi.

Giới hạn nên biết trước: mỗi flow là một mux stream, và `MuxConfig::default()` cho 256 luồng đồng
thời dùng chung giữa TCP và UDP. Một desktop bình thường dừng ở vài chục flow (STUN + RTP + DNS),
nhưng một app mở hàng trăm đích UDP cùng lúc sẽ chạm trần đó và các `CONNECT` phía sau nhận
`TooManyStreams` ở tầng mux và phía SOCKS5 nhận `ConnectionRefused` — đúng cái giá mà chia luồng
theo đích phải trả, và là lý do flow tự đóng sau `UDP_IDLE` 90 s im lặng thay vì sống tới hết phiên.

### Số đo của đường UDP (`release`, loopback)

```
cargo test --release -p mirage-client --test udp -- --ignored --nocapture
```

400 datagram 64 byte, cách nhau 2 ms, một luồng, echo origin trên cùng máy. Mất gói mô phỏng ở
tầng carrier: một record trong hai mươi bị nuốt ở mỗi chiều (`RateLoss` trong
`mirage-client/tests/udp.rs`), chỉ bật sau khi tunnel đã dựng xong.

| Đường | p50 | p90 | p99 | max | quá 150 ms |
|---|---|---|---|---|---|
| app ↔ origin thẳng, không tunnel | 0,07 | 0,10 | 0,13 | 0,15 | 0/400 |
| tunnel, không mất record | 0,38 | 0,51 | 0,79 | 1,05 | 0/400 |
| tunnel, mất 5% record | **0,39** | **15,4** | **17,0** | **62,8** | **0/400** |
| tunnel, hết mất (đo lại ngay sau) | 0,38 | 0,56 | 0,75 | 1,22 | 0/400 |
| burst 2000 gói một luồng | 6,73 | 8,45 | 8,53 | 8,58 | 0/2000 · ~64 000 gói/s |

Bảng trên là số **sau khi có báo lỗ** (`Control::Sack`, xem dưới). Cùng phép đo trước đó:

| Đường, trước SACK | p50 | p90 | p99 | max | quá 150 ms |
|---|---|---|---|---|---|
| tunnel, mất 5% record | 139 | 271 | 645 | 709 | 178/400 |

Ba kết luận:

* **Phần mềm của tunnel rẻ.** 0,38 ms ở p50, 1,05 ms ở max khi đường sạch, 64k gói/s khi burst.
  `TICK` 50 ms của loop không phải sàn trễ, vì record được đẩy ngay khi có dữ liệu chứ không chờ
  tick. Đây là con số nên dùng để trả lời "mua đường hầm này giá bao nhiêu".
* **Hồi phục bây giờ theo RTT, không theo RTO.** 68 record bị nuốt mà gói chậm nhất chỉ tới muộn
  63 ms: bên nhận báo tên record thiếu ngay vòng nó thấy record đến sau lỗ (`SACK_MIN` 5 ms chỉ để
  hãm nhịp lúc bão), bên gửi lấy record đó ra giữa ring và đẩy ra trước việc mới. Cái còn lại trong
  đuôi trễ là một vòng chuyển tiếp + nhịp báo, không phải `RETRANSMIT_TIMEOUT` 200 ms nhân số lô.
  p50 không đổi (0,39 so với 0,38) vì chỉ gói nằm sau lỗ mới phải chờ — trước đó mọi gói đều chờ.
* **Head-of-line vẫn còn, chỉ khác là nó được chữa nhanh.** p90 nhảy từ 0,51 lên 15,4 ms: khoảng 10%
  gói dính lỗ nào đó trên đường của nó. 15 ms nằm dưới ngân sách mouth-to-ear của RTP (150 ms), nên
  đường này nay chạy được thoại trên loss 5% mà không cần đổi nghĩa của tầng record.

### Cái đuôi 140–204 ms, và hai nhát cắt (`rtt.rs`, `HOLE_REASK`)

Bảng trên không phải số ổn định. Chạy lại chính phép đo đó trên code SACK, đuôi thành p50 0,41 /
p90 15,9 / **p99 140,1 / max 203,7**, bốn gói vượt 150 ms. p50 không nhúc nhích, tức đây không phải
tải hay schedule — mà là đúng những record có *lời báo lỗ* bị nuốt trên chính cái đường vừa làm
mất record, và khi đó không còn gì ngoài `RETRANSMIT_TIMEOUT` 200 ms. p99 17,0 của bảng trước là kết
quả may của một lần chạy; con số thật của thiết kế là 140.

Hai việc, và phép đo nói rõ việc nào trả tiền:

1. **Báo lỗ là trạng thái, không phải sự kiện.** Mask được tính lại từ những gì đang giữ nên nhắc
   lại vô hại — peer phát lại đúng record đó, cửa sổ replay vứt bản trùng. Nay lỗ chưa lấp được gọi
   tên lại mỗi `HOLE_REASK` 100 ms, tối đa `HOLE_REASK_MAX` 4 lần cho mỗi bộ lỗ; cap là cho cái lỗ
   mà peer *không thể* lấp (record chưa từng được ack), vì không cap thì hỏi mãi vô hạn.
   `stats.sack_repeats` tách "báo nhiều vì report mất" khỏi "báo nhiều vì peer không trả lời".
2. **Timer đọc từ đường, không từ hằng số.** `crates/engine/src/rtt.rs` dựng Jacobson/Karels nguyên
   số (`srtt`, `rttvar`, `rto = srtt + 4×rttvar`) từ hai vòng gửi-nhận tunnel đã trả giá sẵn: poke
   lúc nghỉ được ack, và record được phát lại vì bị gọi tên. Karn theo nghĩa rộng: mọi lượt phát lại
   vứt mẫu đang bay, `adopt` vứt mẫu cũ vì nó thuộc carrier khác. `RETRANSMIT_TIMEOUT` chỉ còn là
   giá phát hành cho tới sample đầu tiên.

Hai sàn cho hai trạng thái của ring, vì một con số không đúng cho cả hai (`Connection::sweep_interval`
chọn theo `session.ring_len()`):

* **Backlog đầy → `RTO_MIN` 200 ms.** Lúc đó timer là *nhịp quét* một đống đang xếp hàng, không phải
  phán quyết về một record; hạ nó chỉ mua được hiếm và trả bằng bản trùng trên đường bận. Cái mà đo
  được ở chiều đầy là ngược lại và đó mới là defect thật: đường SEA↔EU 250 ms thì nhịp 200 ms nổ
  trước khi record kịp về, tức phát lại byte chưa mất. Test
  `a_slow_path_does_not_resend_bytes_that_are_still_in_flight` giữ cả hai chiều: đường đã đo 250 ms
  không được quét ở 200 ms, đường chưa đo thì vẫn quét đúng mốc phát hành.
* **Backlog ≤ `RETRANSMIT_BATCH` → `SPARSE_MIN` 20 ms.** Không có hàng đợi nào giải thích cho im
  lặng nữa, nên im lặng là bằng chứng, và cái giá 200 ms trước đó là trễ thuần tuý của một flow gần
  như không dùng tunnel (DNS, STUN, một cuộc gọi). Đường đo không có sample thì vẫn giữ
  `RTO_INITIAL`: thưa không phải bằng chứng của nhanh.

Đo lại, cùng lệnh, hai lần chạy liên tiếp:

| tunnel, mất 5% record | p50 | p90 | p99 | max | quá 150 ms |
|---|---|---|---|---|---|
| report đơn + timer 200 ms (bảng trên) | 0,39 | 15,4 | 17,0 → 140,1 | 62,8 → 203,7 | 0 → 4/400 |
| chỉ hỏi lại report (`HOLE_REASK`), timer vẫn 200 ms | 0,39 | 15,8 | 141,7 | 203,0 | 4/400 |
| + sparse RTO | 0,38 | **0,81–0,88** | **16,5–16,7** | **16,8–17,3** | **0/400** |

Ba điều đọc được từ bảng:

* **Nhát cắt là sparse RTO, không phải hỏi lại report.** Thêm `HOLE_REASK` một mình không nhúc nhích
  con số nào (hàng 2 gần bằng hàng 1). Lý do: trên loopback record bị nuốt được *quét* thấy trước
  khi lời nhắc thứ hai tới hạn. Hỏi lại vẫn được giữ vì nó là lập luận cho đường chậm — ở 250 ms thì
  nhịp quét ≥ `RTO_MIN` 200 ms và `sparse_rto` ≈ srtt, nên report chính là lối rẻ nhất; nó có test
  trong engine, không có bằng chứng ở phép đo này.
* **Cả dải 15 ms biến mất, không chỉ đuôi.** p90 từ 15,4 xuống 0,88 ms vì head-of-line giờ được chữa
  trong ~16 ms thay vì ~200 ms. Ngân sách M2 ("p99 thêm ≤ 15 ms") nay cách 1,6 ms: p99 tuyệt đối
  16,5 so với 0,76 ms của đường sạch. Đuối hiện tại đúng bằng sàn `SPARSE_MIN` cộng một nhịp, tức
  con số cần chỉnh để chốt ngân sách là 20 ms, không phải thêm cơ chế nào nữa.
* **`records mất` tăng 68 → 123 là dấu vết của chính cơ chế, không phải hỏng.** Bộ đếm nuốt
  1-record-trong-20 mọi thứ nó *gửi*, mà quét nhanh hơn thì gửi nhiều bản trùng hơn. Muốn tách hai
  loại phải đếm ở tầng record đã ack, không ở wrapper của test.

Burst cũng đo lại trên code này: 2000/2000 về sau 0,04 s = 50 322 gói/s, p50 9,63 / p99 12,19 /
max 12,35 ms. Con số cũ ~64 000 gói/s; độ lệch đó là nhịp CPU của máy đo, độ trễ thì không đổi ở
p50, nên dùng 50–64k làm dải.

Việc đã làm ở bước này:

* **`mirage-wire::ctrl`** thêm `Control::Sack { through, base, mask }` (25 byte, vẫn nằm trong bucket
  padding đầu tiên). `mask` đặt bit tại vị trí `base + k`, `base == through + 1`; `Sack::holes()` lọc
  mọi tên nằm tại hoặc dưới floor, tức một peer bịa lỗ ở vùng đã ack không xin được gì.
* **Báo lỗ không thay thế ack.** Hai message đi song song. Đây là điểm sống còn cho tương thích:
  một peer cũ giải mã `Sack` ra `UnknownType` và vứt, nên nếu floor chỉ nằm trong `Sack` thì ring của
  peer cũ không bao giờ co, đường hầm kẹt `Overrun` thay vì chỉ chậm như trước.
* **Bên nhận** gọi `report_holes()` từ chỗ record được xếp vào hàng đợi out-of-order, không từ tick,
  và report bị dồn nhịp theo `SACK_MIN` rồi thử lại ở record hoặc tick kế tiếp — bị hoãn chứ không
  bị bỏ. `Control::Sack` đi khi có lỗ *chưa từng được nêu tên*, và với một bộ lỗ không đổi thì được
  nhắc lại theo `HOLE_REASK` (xem mục trên): bản nhắc là một record trùng mà peer vứt được, còn
  bản mất là một cái lỗ phải chờ quét.
* **Bên gửi** trả lời bằng `Session::replay(&seqs)`: một lượt quét ring theo thứ tự tăng dần, chỉ
  đưa về đúng record được gọi tên và còn giữ. `retransmit_batch` vẫn chạy song song — báo lỗ có thể
  trượt, và timeout là lối đi duy nhất khi nó trượt.

Một lượt dò lỗi sau đó, đọc lại từng file của đợt UDP + SACK rồi tới những file chưa ai đọc lại:

* **`LinkError::Malformed` mang nghĩa khác nhau trên hai carrier, và loop giờ phân biệt.** Trước
  đây cả hai nhánh đi chung một đường: đếm `bad_records` rồi bỏ qua. Trên carrier datagram là đúng
  — mỗi record là một gói, hỏng một không liên quan gói sau. Trên TCP thì không: ranh giới record
  tồn tại chỉ vì một độ dài 4 byte nói nó nằm đâu, nên một độ dài nói dối nghĩa là mọi record sau
  đó bị đọc từ chỗ sai. Bỏ qua nghĩa là loop xoay mãi trên rác, vẫn báo carrier lành, và thứ duy
  nhất dừng nó là `KEEPALIVE_SILENCE` 100 s — mà timer đó cũng không nổ, vì socket còn tốt và peer
  còn trả lời poke. Nay: stream mất định vị là dừng, hoặc chờ resume nếu đang đổi carrier. Hai test,
  mỗi chiều một, và `Link::recv` ghi rõ carrier nào được phép trả lỗi nào.
* **`TcpLink::recv` chối một độ dài nhỏ hơn 24 byte** trước khi đọc nốt chỗ byte đó. Không record
  nào hợp lệ ngắn hơn header, kể cả probe rỗng; đọc tiếp rồi đưa lên chỉ đổi "sai định vị" thành
  "payload hỏng", tức cái đếm được nói sai nguyên nhân.
* **Bit phân mảnh ra khỏi `Flags::KNOWN`.** `FRAG_MORE`/`FRAG_LAST` được khai báo từ đầu và chưa ai
  đặt, vì tầng dưới từ chối phân mảnh ở cả hai chỗ có thể phân mảnh: `mux` không cắt frame, `socks5`
  không chuyển tiếp datagram chia mảnh. Để bit nằm trong tập "chấp nhận" nghĩa là một build tương lai
  gửi mảnh sẽ được hiểu nguyên vẹn thành *một gói trọn* — hỏng im lặng. Nay header đó bị từ chối,
  và chú thích nói rõ: thêm bộ ráp mảnh thì thêm bit lại, cùng một commit.
* **Xoá `mirage-relay::writequeue`.** Không ai dùng: pump tách đôi socket nên mỗi chiều tự
  `write_all` trên nửa của nó, phần byte chưa đi nằm trong buffer của OS; một hàng đợi riêng chỉ
  thêm một bản sao, thêm một ngưỡng phải chỉnh, và thêm chỗ để byte ẩn khi luồng đã đóng. Chín test
  của nó theo file. `pump.rs` giữ lại đoạn giải thích vì sao không có hàng đợi.
* **`adopt` quên danh sách lỗ đã báo.** Lời xin đi trên carrier vừa chết có thể chưa tới nơi, còn
  loop thì cố ý không nêu lại một lỗ đã gọi tên. Quên danh sách ở đây đổi một bản báo trùng (một
  record) lấy việc không phải ngồi chờ hết `HOLE_TIMEOUT` trên chính con đường vừa chứng minh nó
  chập chờn.
* **`StopReason::Stalled` in kèm `sacks`/`fast_retransmits`/`retransmits`**, vì đó là câu hỏi duy
  nhất mà một báo cáo hiện trường không tự trả lời: `sacks = 0` nghĩa bên này chưa từng xin (lỗ ở
  sequence 0, hoặc hai build không hiểu message), còn cả hai con số nhích mà lỗ vẫn còn nghĩa bên
  kia trả lại đúng số byte không dùng được — hai build lệch nhau, không phải mất gói.

* **`ReplayWindow::shift_up` có hai nhánh, lịch test chỉ đi một nhánh.** Cả suite cũ dịch chuyển
  ba record một lần, tức `words = 0, bits > 0`: nhánh xoay cả word (`rotate_right` rồi dọn) chưa
  từng được chạy, và nhánh carry giữa hai word chỉ được chạy với nội dung một bit. Logic thì đúng
  — không tìm ra lỗi nào khi đọc. Thiếu là phủ test, nên đã thêm hai (`a_shift_that_spans_whole_words_still_remembers_what_it_should`,
  `a_word_rotation_clears_the_words_it_wrapped`) và đã kiểm chúng *cắn* thật bằng cách sửa hỏng từng
  nhánh: bỏ dọn word quay vòng → `seq 192` báo `Duplicate` cho một record chưa tới; lệch carry một
  bit → `seq 76` cũng vậy. Hướng hỏng của hai chỗ này đều là **rơi dữ liệu sống** (record mới bị
  nhận là trùng rồi bị bỏ), không phải giữ rác, nên nó thuộc loại im lặng lâu nhất.

* **`issue` đốt một sequence trước khi hỏi ring còn chỗ không.** `Session::issue_inner` lấy
  sequence từ ledger rồi mới `ring.push`; `push` từ chối khi ring đầy, nên một record bị từ chối
  **mất số mà không vào ring** — `next` của ring tụt lại sau ledger một bước. Record *kế tiếp*
  gọi `push` với số lệch, và `push` có `debug_assert_eq!(seq, next)`: bản debug panic ngay tại
  chỗ ring tràn. Đường đó không phải lý thuyết — bốn chỗ gửi record điều khiển (ack, báo lỗ,
  keepalive, `Hello`) đều `match` lấy `Err` rồi thử lại ở nhịp sau, tức đúng cái kịch bản ring đầy
  mà tunnel vẫn phải trả lời. `flush` thì không bao giờ đụng tới, vì nó tự nhịp theo
  `send_capacity()`. Nay chỗ được hỏi trước khi số bị đốt, và test
  `a_refused_record_costs_no_sequence` giữ cả hai chiều (từ chối không đốt số, và không panic).
  Đã kiểm test cắn thật: bỏ đoạn hỏi chỗ đi, nó panic ở `sendring.rs:110` đúng như mô tả.

* **Nhịp quét truyền lại bị khoá theo ô 50 ms.** `TICK` là nguồn thời gian duy nhất của vòng lặp
  (`tokio::time::interval`), và `on_tick` chỉ chạy khi tới ô, nên mọi deadline nhỏ hơn ô bị làm
  tròn lên: `SPARSE_MIN` 20 ms *không bao giờ tới được*, vì mỗi lần hết hạn chờ `due_for_retransmit`
  đã muộn tới nửa ô. Hệ quả không phải "gửi trễ 30 ms" mà là **nhánh thưa chết hẳn**: `sparse_rto`
  sinh ra để đường RTT lớn quét chậm lại, còn ở đây nó luôn bị `TICK` thắng, tức mỗi record trễ nằm
  chờ trung bình 25 ms thêm trước khi được nhắc — nhiều hơn cả `SPARSE_MIN`, nên cái giá của việc
  quét thưa còn đắt hơn quét dày. Nay vòng `select!` có nhánh riêng cho deadline đó (`retry_sleep`,
  đặt lại từ `due_for_retransmit`, đọc qua `wait_for_retry`), và `TICK` chỉ còn là nhịp dọn dẹp.
  Test `a_sweep_wakes_on_its_own_deadline_not_on_the_next_tick` dựng tick thô gấp 3 lần hạn chờ rồi
  đếm số lần quét rơi vào ô tick; đã kiểm nó cắn: tắt nhánh đi, số đếm đúng bằng số ô.

* **`ReplayWindow::check` chấp một bước nhảy xa hơn cả cửa sổ.** Nhánh `seq > high` dịch `shift.min(size)`
  rồi dời mốc cao nhất, tức một sequence tùy hứng dọn sạch bitfield: từ lúc đó mọi record *đang thực sự
  bay* lớn hơn mốc mới trừ đi `size` bị phân loại `TooOld` và bỏ. Triệu chứng duy nhất là `too_old_dropped`
  tăng — tunnel rơi dữ liệu sống, nằm chờ một lỗ hàng triệu record, và không lỗi ở đâu cả. Mất gói
  không tạo ra được bước nhảy đó: sender phát số theo thứ tự tuyệt đối và `Session::new` đã bắt
  `replay_window >= ring_capacity`, nên khoảng nhảy hợp lệ tối đa đúng bằng cửa sổ. Nay vượt ngưỡng
  trả `ReplayVerdict::Desynchronised { high, got }`; `mark` cùng chốt (một record hỏng duy nhất không
  dời được lịch sử của cả phiên); `Session::receive` dịch thành `ReceiveError::Desynchronised` và vòng
  lặp dừng đường hầm — ledger của peer sống qua đổi carrier nên resume chỉ đưa về cùng chỗ hỏng, còn
  reconnect mở hai không gian số mới. Bốn test cửa sổ (`a_jump_past_the_window_is_refused_and_costs_nothing`,
  `a_jump_of_exactly_the_window_is_still_loss_not_desync` giữ ranh giới `>` chứ không `>=`,
  `mark_does_not_move_the_window_into_another_sequence_space`, `a_huge_jump_still_leaves_the_window_usable_afterwards`),
  một ở phiên (`a_record_beyond_the_window_costs_the_window_nothing`), một ở loop
  (`a_peer_outside_the_replay_window_ends_the_tunnel`). Đã kiểm ngược: tắt chốt đi, cả sáu fail, bản
  loop fail ở `Applied::Hole` — tức nó *treo chờ lỗ* thay vì dừng. Một hệ quả phụ đáng nói: `Gap { missing }` trước đây mở tới `u64` mà không ai đọc
   (lỗ ở loop sinh từ điểm liên tục của `Contiguous`, không từ con số này), nên nó chỉ có thể nói
   sai trong báo cáo; nay nó bị chặn ở `size - 1` nhờ chính chốt trên.

* **`max_streams` là hạn mức *tổng số lượt mở*, không phải số lượt mở cùng lúc.** `Stream::should_forget`
  chỉ cho retire trạng thái `Closed` (hai `Fin`), giữ lại `Reset` "để frame muộn được nhận ra" — mà
  không có timer nào dọn mấy tombstone đó, và `Mux::open` đếm *mọi* entry. Luồng chết yểu là trường
  hợp phổ biến: tab đóng giữa chừng, target từ chối connect, client biến mất trước `OpenOk`. Sau 256
  lượt kiểu đó, tunnel không mở thêm được luồng nào nữa cho tới khi reconnect, và triệu chứng là
  "mạng vẫn tốt nhưng không vào được site mới". Nay `should_forget` chấp nhận mọi trạng thái cuối (ids không
  tái dùng nên không thể nhầm với luồng sống), `Mux::forget` chỉ retire thật sự và trả `false` cho luồng
  còn sống, nên đường nào muốn giết luồng phải `reset` trước — đúng thứ `TunnelCore::reset_stream` làm.
  `Window` muộn cho id đã retire thành `UnknownStream` ở mux, và `on_frame` bỏ nó đi cùng nhóm với
  `Data`/`Fin`/`Rst`: nếu không, mỗi frame là một dòng `warn!`, biến một lượt đóng bình thường thành
  bão log. Test: `an_aborted_stream_frees_its_place_in_the_table`,
  `a_window_for_a_retired_stream_is_unknown_not_a_corruption`,
  `a_window_that_arrives_after_the_teardown_is_dropped_not_an_error`; đổi ngược chốt là cả ba cắn.

* **`let _ = shared.deliver(...)` đổi một lỗi cứng thành dòng byte hỏng.** Hàng đợi vào của luồng là
  *unbounded* (có chủ đích: trần thật là credit của peer, không phải độ sâu channel), nên nó chỉ hỏng
  vì một lý do — relay đã chết, không còn ai đọc. Nuốt lỗi đó nghĩa là: byte bị bỏ im lặng mà mux thì
  không truyền lại, tức cả hai bên tưởng dòng còn lành; credit của số byte đó không bao giờ được trả;
  và entry vẫn nằm đó giữ chỗ. Với `Fin` còn tệ hơn, vì sau nó không còn frame nào tới để dọn. Nay
  `deliver`/`deliver_fin` trả `Result` (hai cái alias `try_deliver`/`try_deliver_fin` bị bỏ theo, chúng
  chỉ tổ đọc như "có thể hỏng vì đầy"), và người gọi phải kết thúc luồng: `reset_stream` gửi `Rst` để
  peer nhả credit và socket của nó ngừng bị đọc. Test: `bytes_for_a_relay_that_is_gone_end_the_stream`,
  `a_fin_for_a_relay_that_is_gone_ends_the_stream_too`.

* **Comment nói "handle bị dropped tức là luồng đóng" — sai, và không có `Drop` nào ở đó.** `OnFrame::OpenOk`
  làm `waiter.send(Some(handle))`; nếu receiver đã bị đóng (SOCKS5 client bỏ tab, hoặc
  `OPEN_DECISION_TIMEOUT` 30 s của nó hết hạn) thì `send` trả lỗi, handle bị drop theo, và entry trong
  `streams` cùng mux vẫn sống. Peer thì đã coi luồng là mở nên tiếp tục chuyển dữ liệu vào đó — đúng
  cái lỗ ở mục trên. Nay không có người nhận là `reset_stream`. Test
  `an_open_whose_waiter_left_before_openok_is_reset_not_leaked`. Đã cân nhắc thêm `Drop` tự đóng luồng
  cho chắc: không làm, vì mọi đường thoát *bình thường* của pump đều fin/reset tường minh, còn Drop thì
  chỉ thêm tác dụng khi task bị panic — đổi một lỗi im lặng hiếm lấy những cú `Rst` bất ngờ trên luồng
  còn sống là không đáng.

* **`wait_writable` trả lời y nhau cho "hết credit" và "luồng đã chết" → relay quay vòng đốt một core.**
  `StreamShared::close()` đánh thức mọi người chờ (đúng, đó là nghĩa vụ của nó), nên `wait_writable` trở
  về tức thì trên luồng chết; `outbound` lại chỉ `continue`, hỏi `writable()` — vẫn 0 — chờ tiếp, và vòng
  lặp đó **không có điểm await nào**. Không phải "chậm" mà là spin: tốn một core, không đọc socket nữa
  nên `try_join!` không bao giờ trả về, và socket của ứng dụng bị giữ sống dù dữ liệu không còn đi đâu.
  Trigger thực tế: peer gửi `Rst` khi client đang upload dở. Nay `TunnelWriter` có `is_terminal()` (mặc
  định `false` cho writer chỉ kết thúc bằng lỗi) và `outbound` kiểm nó ngay sau `wait_writable`; trả
  `Err` chứ không `Ok` — phần byte còn lại trong socket sẽ không bao giờ tới peer, nên một `Fin` sẽ nói
  dối là đóng sạch. Test `a_stream_that_dies_mid_upload_ends_the_pump_instead_of_spinning` đếm số lần hỏi
  credit và có trần thoát (`SPIN_LIMIT`) để cái hỏng hiện ra bằng assertion thay vì treo cả suite; tắt
  chốt đi là nó fail thật (`res.is_ok()`). Test contract ở tầng handle:
  `a_closed_stream_is_terminal_not_merely_stalled`.

* **Chiều ghi của relay UDP nằm ngoài cái đồng hồ mà chính nó hứa.** `pump_udp` bọc cả hai lượt đọc
  bằng `UDP_IDLE` 90 s, nhưng `write_dgram` thì không — và nó ngồi *giữa* hai lượt `select!`. Peer ngừng
  cấp window là `write` chờ vô hạn: association không đọc socket nữa nên datagram của ứng dụng chất lại
  trong OS buffer, chỗ luồng bị giữ, và cái `fin` cuối hàm (thứ báo cho bên kia nhả association *ngay*
  thay vì chờ hết đồng hồ của nó) không bao giờ chạy. Cùng lỗ hổng ở phía client — `mirage-client` cũng
  gọi `write_dgram` trần. Nay cả hai đi qua `push_dgram`, một chỗ duy nhất giữ cái deadline. Đã kiểm
  bằng `a_write_stalled_by_credit_gives_up_on_the_idle_clock`: thay `UDP_IDLE` bằng cỡ một năm thì test
  nhận `Err(Elapsed)` từ timeout bọc ngoài, đúng như triệu chứng hiện trường.

* **Câu hỏi còn lại từ vòng duyệt trước — "peer `Fin` rồi, `closed` vẫn false, `write` có kẹt vĩnh viễn
  không?" — trả lời là có kẹt, nhưng đó *không phải* lỗi để sửa.** `Fin` chỉ nói bên kia hết gửi, không
  nói họ hết đọc: HTTP/1.0 half-close sống nguyên với hình đó, và một upload chậm qua sóng di động có
  thể để window dưới mức tiến vài chục giây mà vẫn lành. Trần credit mặc định 1 MiB, nên cắt theo timer
  ở 30 s nghĩa là cắt mọi đường chậm hơn ~34 KB/s — tức giết lưu lượng thật để dọn một trường hợp hiếm.
  Cái thật sự cần phân biệt là "chậm" và "chết", và ba mục trên (terminal, deliver lỗi, no-taker) đã lo
  hết phần đó. Vì vậy không thêm stream stall timeout; chỉ siết để tín hiệu chết được nhìn thấy tức thì.

* **Lượt duyệt sau đi ngược đường *từ chối*, và tìm ra một lỗ do chính lượt trước để lại.** Sau khi
  `Mux::forget` chỉ nhận retire stream ở trạng thái cuối (đúng), luồng bị peer trả lời `OpenErr` không
  còn ai đổi trạng thái: `mux.on_frame` bắn `OnFrame::OpenFailed` mà không đụng `Stream`, còn
  `TunnelCore` thì `streams.remove` + `mux.forget` — mà `forget` trả `false` cho stream còn `Open`.
  Tức mỗi lượt "target từ chối connect", mỗi refusal theo policy, mỗi tab đóng giữ lại một chỗ vĩnh
  viễn trong `max_streams` **ở phía client**: đúng cái bẫy vừa gỡ phía node, chỉ khác là chất xúc tác
  rẻ hơn nhiều (một site chết là đủ). Ba map teardown (`awaiting_ok`, `streams`, mux) nay gom vào
  `TunnelCore::retire`, và `retire` reset trước rồi mới forget. Đường `take_records_limited` lỗi cũng
  thiếu đúng một chân — nó dựng `Rst` và dọn mux/streams nhưng bỏ waiter nằm lại, tức câu hỏi đã có
  đáp án mà người hỏi vẫn ngồi hết `OPEN_DECISION_TIMEOUT`. Test:
  `a_refused_open_frees_its_place_for_the_next_open`,
  `an_open_that_does_not_fit_the_record_resolves_the_waiter`; xoá dòng `stream.reset()` trong `retire`
  là cắn cả hai, cộng thêm `bytes_for_a_relay_that_is_gone_end_the_stream`.

* **`Open` bị mux từ chối phải được trả lời — nhưng chỉ trả lời.** Trước đây `TooManyStreams` và
  `WrongInitiator` rơi vào nhánh `Err(e) => Err(...)`, loop chỉ `warn!` một dòng, nên SOCKS5 client
  giữ socket và chờ hết 30 s. Chạm trần `max_streams` không phải một kết nối kẹt mà là *mọi* kết nối
  mới xếp hàng 30 s, và ứng dụng kết luận "internet chết". Nên giờ có `TunnelCore::refuse`: queue một
  `OpenErr` mang mã SOCKS5, không đụng gì khác. Cái bẫy nằm ở chỗ tưởng nên gọi `reject`: id trong
  `WrongInitiator` là id thuộc **nửa của ta**, rất có thể đang là một luồng sống — `reject` sẽ retire
  nó, tức đổi một lời dò thành một phát đạn vào kết nối đang chạy của chính mình, với bất kỳ id nào
  kẻ tấn công đoán được (và kẻ đã có node key thì đọc được cả log của ta). Test:
  `a_full_stream_table_answers_the_open_instead_of_ignoring_it`,
  `an_open_using_our_own_id_space_is_answered_not_dropped`, và cái chặn regression thật sự là
  `a_refusal_of_an_id_we_are_using_does_not_kill_our_stream` — đổi `refuse` thành `reject` là nó fail.

* **Trần luồng được kiểm trước cả bản trùng `Open`.** `accept_remote` xét `streams.len() >= max` rồi
  mới xét `contains_key`, nên khi bảng vừa đầy, một `Open` *phát lại* cho stream đang sống bị trả
  `TooManyStreams` — mà lượt sửa ngay trên khiến engine đáp lại bằng `OpenErr`. Kết quả: đúng cái
  kịch bản mà tính idempotent của `Open` sinh ra để chịu (ack trượt, record phát lại) giờ cắt đôi một
  kết nối đang truyền tốt, chỉ vì áp lực ở chỗ khác của bảng. Kiểm trùng nay đứng trước kiểm trần;
  trần vẫn enforced cho id thật sự xin chỗ mới. Test:
  `a_retransmitted_open_does_not_need_a_new_place_in_the_table`.

* **Một frame không gói nổi đầu độc cả record, và giết nhầm nạn nhân.** `Mux::pack` trả `Err` cho mọi
  lỗi encode, kể cả khi đã gói xong mấy frame trước đó. Người gọi (`take_records_limited`) nhân lỗi
  đó để reset `remaining[0]` — tức **stream của frame vô tội**, không phải stream của frame hỏng — rồi bỏ
  luôn các byte đã gói. Với `Window` nghĩa là peer không bao giờ nhận lại credit và đứng lại trên một
  stream mà hai bên đều tưởng đang chạy; với `Fin` là dòng bị cắt mà bên kia tưởng đóng sạch; và frame
  hỏng vẫn ở đầu hàng đợi nên lượt sau lại giết oan một stream nữa, vô hạn. `pack` nay dừng ở frame
  hỏng (giữ những gì đã fit), để lượt kế nó thành frame đầu tiên và bị báo đúng là bất khả thi; lỗi
  mới `MuxError::Unencodable { kind, len }` tách "payload sai kind" khỏi "record nhỏ quá", vì hai cái
  đòi hai câu trả lời khác nhau — cái sau đổi path, cái đầu là bug ở phía gửi. Nguồn thật duy nhất tìm
  được của frame như vậy là `reject(id, b"")`: `OpenErr` bắt buộc có byte mã trả lời, nên lý do rỗng
  nay được đệm bằng `GeneralFailure`. Test:
  `a_frame_that_cannot_be_encoded_stops_the_record_without_losing_the_rest`,
  `a_refusal_with_no_message_still_leaves_the_outbox` (fail bằng cách đòi `OpenErr`, không nhận `Rst`).

* **Một bản `Open` phát lại mua được một lượt DNS và một bắt tay TCP ra ngoài (tìm ở `tunnel`).**
  Chống trùng của session tính theo số thứ tự record, và trí nhớ đó mất khi resume — nên bản phát lại
  của cùng một `Open` xuống tới mux hai lần, thật chứ không phải lý thuyết. `take_pending_opens` được
  rút hết mỗi record, nên core không còn cách nào phân biệt "đang dial" với "mới xin": mỗi bản trùng
  lại xếp hàng đợi một lượt dial, node tốn một lookup cộng một handshake, rồi socket thừa bị chốt chống trùng
  của `accept` bỏ đi. Chiều ngược lại hỏng hơn: nếu cái mất chính là `OpenOk`, peer phát lại và nhận
  im lặng, ngồi hết `OPEN_DECISION_TIMEOUT` trên một kết nối đang chạy tốt ở phía node. Core nay giữ
  `dialling` (id đã giao cho connector mà chưa có phản hồi) — vào lúc queue, ra ở `accept` hoặc `retire`;
  bản trùng của luồng **đã nhận** được trả lời lại bằng một `OpenOk` 24 byte, bản trùng khi còn đang
  dial thì bỏ qua. Trần bộ nhớ của nó là `max_streams`, vì mỗi id trong đó đang giữ một entry mux.
  Phía client chịu được `OpenOk` thừa vì `awaiting_ok` đã gỡ từ bản đầu. Test:
  `a_retransmitted_open_is_answered_not_dialled_twice`,
  `a_second_openok_for_the_same_stream_changes_nothing`; bỏ chốt `dialling` là test đầu fail.

* **Lượt dial về muộn hơn `Rst` dựng lại một luồng đã chết (tìm ở `accept`).** Cùng họ với lỗi trên,
  khác chỗ hỏng: `accept` chỉ kiểm tra `streams` còn id đó không, mà `retire` thì đã xóa nó khỏi cả ba
  map — nên một cái connect chậm (DNS + handshake tới 10 s mỗi địa chỉ) quay về đúng lúc peer đã bỏ
  cuộc cho ra: một handle sống cho id mux không còn biết, một `OpenOk` gửi tới peer trả `UnknownStream`,
  và một pump relay socket thật vào khoảng không cho tới khi đích tự đóng. Chốt mới hỏi cả mux: không
  còn entry là từ chối và để socket rơi, không cần báo lại gì, vì peer đã báo rồi. Test:
  `a_dial_that_lands_after_the_peer_reset_does_not_resurrect_the_stream` (fail đúng chỗ `accept` trả
  `Some`, ghi trước khi sửa để chứng minh lỗ có thật).

* **Đường "carrier chết" không cần sửa — nhưng cần một cái neo.** Đi tìm chỗ này là để hỏi: khi loop
  thoát, stream đang kẹt trong `wait_writable` hoặc đang đọc socket thì ai dẹp? Trả lời: hợp ngữ
  channel làm hết, và làm đúng hơn một `Drop` thủ công. `TunnelCore` chết kéo theo `StreamShared`,
  sender phía đọc đóng lại, `StreamReader::read()` trả `Err(Tunnel)` chứ không phải `Ok(None)`, và
  `try_join!` **huỷ** hướng kia ngay cả khi nó đang ngủ trên credit — huỷ thì không cần ai đánh thức
  `Notify`. Rẻ hơn nhiều so với thêm `close_all()` vào `Drop`: không trạng thái mới, không thứ tự dọn
  dẹp để sai. Vì nó mong manh theo nghĩa "đổi một nhánh match là hỏng âm thầm", nó có test riêng:
  `a_relay_task_ends_when_the_tunnel_dies` dựng đúng hình thái kẹt nhất (credit bằng 0, writer ngủ
  trong `wait_writable`, reader ngủ trong `recv`), rồi drop core và đòi pump phải thoát trong 2 giây.
  Đổi `read()` sang `Ok(None)` — coi tunnel chết như EOF sạch — là test đó fail, và fail bằng cách treo
  chứ không bằng cách báo nhầm, nên nó giữ cả hai hướng của lỗi.

* **Mảnh thứ tư của M4: một supervisor biến "carrier chết" thành "phiên đổi đường" (tìm khi nối).**
  Ba mảnh trước đã đúng và đã test riêng — loop park thay vì chết (`CarrierHealth`, `SWAP_GRACE`),
  engine adopt được carrier lạ, `TunnelConfig::open_standby` biết quay số ngược hướng — nhưng không
  ai đọc tín hiệu và tiêu lượt quay số, nên mọi cái chết vẫn đi đường dỡ-rồi-nối-lại và mất sạch
  stream. `crates/mirage-client/src/failover.rs` là người đọc đó: `Supervisor::run` chờ
  `CarrierHealth::wait_for_carrier`, gọi `open_standby`, rồi `swap`. Ba quyết định đáng ghi lại:

  * **`Supervisor` giữ `Weak<Tunnel>`, không `Arc`.** Đây không phải chuyện gọn gàng mà là chuyện
    daemon có dỡ được tunnel hay không: một `Arc` mạnh làm `Arc::try_unwrap` thất bại vĩnh viễn, và
    task giữ tunnel (kèm cổng SOCKS5) sống sau khi chủ của nó tin là đã buông. Chính lượt viết test
    đầu tiên bắt được điều này — bản `Arc` mạnh làm `try_unwrap` panic đúng như chú thích trong test
    nói. Nhưng chỉ đổi sang `Weak` ở trường là chưa đủ: `select!` trên `Arc` đã upgrade vẫn giữ nó
    suốt thời gian chờ, nên cell phải là một `Arc<CarrierHealth>` riêng
    (`Tunnel::health()`) và `upgrade()` chỉ sống trong một lượt.
  * **`Tunnel::swap` ghi lại transport mới.** `open_standby` xếp hạng "xa transport vừa chết", nên một
    `swap` trả `Ok` mà không cập nhật thì lần chết thứ hai sẽ quay số đúng cái transport vừa hỏng —
    đúng thứ một standby không được làm. Trường `carrier` thành `AtomicU8` (hai biến thể, encode là
    ép kiểu, round-trip toàn phần) thay vì `Mutex<Carrier>`, vì truy cập là đọc-khi-chết/ghi-khi-swap.
  * **Daemon dỡ theo thứ tự supervisor-trước.** `Running.tunnel` đổi từ `Option<Tunnel>` sang
    `MirageTunnel { Arc<Tunnel>, Option<JoinHandle> }` (Deref về `Tunnel` nên mọi chỗ đọc
    `is_up`/`stop_reason`/`socks_port` không đổi). `shutdown` abort supervisor rồi **await** nó —
    không await thì một lượt cứu đang bay vẫn giữ `Arc` đã upgrade, và `try_unwrap` hỏng đúng vào lúc
    tệ nhất: một cú dừng giữa failover. Đường dự phòng khi `try_unwrap` vẫn hỏng (`senders().stop()`
    + log) là để rò bước êm chứ không panic: cổng và socket vẫn được nhả bởi `Drop`.

  Đo được, không phải chỉ suy luận: `tests/supervisor.rs` dựng một node thật trên **cả hai** carrier
  chung một `Registry`, mở stream qua echo, rồi cắt carrier đang dùng giữa phiên. Năm test:
  `a_session_whose_quic_carrier_dies_is_moved_onto_tcp_by_itself` (stream cũ đọc lại đúng byte sau
  khi sang TCP, `status.failovers() == 1`), `a_transfer_in_flight_survives_the_carrier_dying` (1 MiB
  đang truyền thì carrier chết; đòi đủ byte, tức resume + replay thật),
  `repeated_failovers_leave_nothing_behind` (mỗi vòng một node mới, và `Registry` của node phải rỗng
  sau khi tunnel đóng — rò một slot mỗi failover là thứ soak sinh ra để bắt), test chết-hai-lần ở
  dưới, và test bỏ-cuộc-đúng-một-lần ở đoạn sau. Bốn test thuần cho quy tắc xếp hạng ở `lib` (`standby_order`), gồm cái chốt rằng địa chỉ vừa
  hỏng **vẫn được thử**, chỉ
  xuống cuối: NAT rebinding giết đường chứ không giết node, bỏ nó đi là biến mất đường về thành "node
  chết". Kiểm chứng ngược đã chạy: giữ `Arc` mạnh trong `Supervisor` → test đầu panic đúng câu
  "giu Arc manh"; cho `rescue` trả về ngay → test fail sau 8,12 s, tức đúng hết `SWAP_GRACE` chứ
  không phải treo. `xtask soak --failover N` chạy chính các test đó ở `--release` với
  `MX_FAILOVER_ROUNDS=N`, nên mục này đóng được ngoài VPS — khác `soak.ps1`, nó không cần đụng tới
  bản cài 2.0.

  Test thứ tư điều tra một câu mà ba test kia không hỏi được: sau *một* lần đổi, tunnel còn biết
  transport nào là "vừa chết" không? `Tunnel::swap` ghi lại transport mới vì lần chết thứ hai phải
  tránh nó, nhưng chỉ có unit test trên hàm encode/decode của trường đó — tức sổ sách, không phải
  hành vi. `a_second_death_dials_away_from_the_standby_not_back_to_the_first_carrier` giết QUIC rồi
  TCP trong cùng một phiên và đòi chặng hai mở **một kết nối QUIC mới trong khi `accepted.tcp()` vẫn
  là 1**. Phán quyết đọc từ bộ đếm accept của node, không từ `carrier()` của client: một test chờ
  trên sổ sách của chính thứ nó đang kiểm thì không phân biệt được "đã đổi" với "tưởng đã đổi".
  Phá `swap` (bỏ dòng `store`) làm cả ba test đỏ: hai test cũ chờ `carrier()` nên hết 20 s, còn test
  hai chặng thấy node đã nhận đúng một kết nối TCP mới — tức đường đã đi — rồi vỡ ở câu assert
  `carrier()`. Đó là khác biệt giữa "hỏng vì không sang" và "sang rồi mà không nhớ đã sang".

  Để giết được carrier TCP giữa phiên, harness phải có thêm một *valve*: node nghe TLS trên cổng
  trong, client chỉ thấy một proxy TCP thuần đứng trước, và mỗi kết nối qua valve là một task có
  thể abort. Lý do không abort task accept như bản đầu: sau khi adopt, socket nằm trong task của
  phiên gốc chứ không còn trong task accept, nên abort chẳng đóng gì — bài học đáng ghi vì nó
  đúng với bất kỳ ai định "giết kết nối" từ phía server. Valve cũng là hình thái thật hơn: middlebox
  cắt flow, node vẫn sống, và chặng sau cần node còn sống.

  **Nửa còn lại của failover nằm ngoài `mirage-client`: đường ra tới node.** Cả bốn test trên chạy
  trong một process không có TUN, nên chúng không thấy được chỗ này — và đó chính là lý do phải tự
  đi tìm. Khi tunnel chạy thật, daemon là thứ quay số, không phải sing-box, nên gói của daemon đi
  vào `auto_route` của `tun-in` rồi được proxy ngược vào tunnel đang cần quay số. Bản đầu chỉ có
  `route_exclude_address` chứa địa chỉ giải lúc mở; `open_standby` **phân giải lại tên node**, và
  một bản ghi mới (round-robin, TTL ngắn, resolver xoay) không có `/32` nào trong danh sách đó.
  Hậu quả không phải "chậm" mà là "không đổi được": standby bị chính TUN của mình nuốt, đúng trên
  mạng mà failover quan trọng nhất.

  Cách sửa phải **không phụ thuộc DNS** (`MirageEndpoint::process_paths`): một rule `direct-out`
  khớp theo đường dẫn ảnh của daemon, nên nó còn đúng khi địa chỉ đổi. Hai chi tiết quyết định nó có
  tác dụng hay không:

  * **Rule phải đứng trước `sniff`/`hijack-dns`, không chỉ trước rule `quic → reject`.** Đặt sau
    `hijack-dns` thì phần socket vẫn ra được, nhưng `lookup_host` đứng trước mỗi lần nối lại bị
    `hijack-dns` nhận trước và `dns-remote` trả lời — tức DNS để tìm tunnel lại đi qua tunnel.
    Test `the_daemons_own_traffic_is_claimed_before_dns_is_hijacked` khoá đúng thứ tự này ở cả ba
    mode; đảo rule về sau `hijack-dns` làm nó đỏ (đã thử), và câu assert đọc ra `own=2, sniff=0,
    hijack=1` chứ không chỉ "sai".
  * **Khớp theo đường dẫn, không theo tên.** `292vpn-svc.exe` ở chỗ khác trên đĩa không phải tunnel;
    một rule `process_name` sẽ cấp cho nó đường ra.

  Đây là chỗ duy nhất trong M4 mà phán quyết đúng phải đến từ việc đọc config chứ không từ một test
  end-to-end: không có TUN trong CI thì không có gì để đỏ. `check-singbox` xác nhận sing-box thật
  nhận document mới (37/37), và ba fixture `mirage-*` đã ghi lại thứ tự rule.

  **Và một cái bẫy ở đầu kia của cùng luồng: cứu thất bại thì phải thôi cứu.** `rescue` gửi
  `exhausted` rồi trả về, nhưng `run` quay lại `wait_for_carrier()` — mà hàm đó trả về **ngay** khi
  bit cần-carrier còn bật, và sau một lần cứu hỏng thì bit còn bật suốt phần còn lại của grace. Kết
  quả là vòng quay nóng: hết `MAX_ATTEMPTS` lại vào lại `rescue`, mỗi lượt một loạt bắt tay TLS/QUIC
  đầy đủ, cho tới khi hết 8 s. Đúng vào lúc node đang từ chối kết nối, client lại là thứ dồn nó.

  `wait_until_settled` là câu trả lời: sau một lần cứu, chờ cho cái chết tự hết (bit tắt do swap
  thành công, hoặc loop hết grace rồi chết) thay vì quay lại chờ trên cùng cái bit. Test
  `a_rescue_that_runs_out_of_attempts_does_not_keep_dialling` đóng cổng node trước khi giết carrier,
  rồi đợi chính phán quyết của loop (tunnel chết, `stop_reason == CarrierClosed`) và đòi **đúng hai**
  lượt dial cho một lần chết. Phá `wait_until_settled` làm nó đỏ với "3 lượt dial cho một lần chết" —
  và con số đó là giới hạn dưới, vì mỗi vòng lặp lại còn đẻ ra hai lượt nữa.

  Test đó cũng ghi lại một điều bất ngờ của máy này: một kết nối bị từ chối trên loopback mất ~2,05 s,
  vì WFP của bản 2.0 đang cài nằm trước nó. Vì vậy phán quyết được đặt trên **sự kiện có hạn** của
  loop (grace hết) chứ không trên một `sleep` — một test canh tốc độ dial sẽ đo máy, không đo code.

  `wait_until_settled` chờ trên **bộ đếm cái chết** của `CarrierHealth`, không chỉ trên bit. Với đúng
  một bên quay số thì bit không thể tắt trong lúc chờ, nên chờ bit là đủ; nhưng `Tunnel::swap` là
  public và một người gọi khác (test, router tương lai, supervisor thứ hai) có thể nhận carrier cho
  loop, và khi đó bit tắt rồi bật lại gọn trong một chu kỳ poll 1 s. Chỉ nhìn bit thì lượt đó bị đọc
  là "cái chết đã xử lý" và supervisor ngủ hết grace của cái chết mới. `deaths()` chỉ tăng ở chuyển
  `false → true`, nên `park` lặp lại trên cùng carrier chết (loop gọi nó ở mỗi lỗi nhận) không đẻ ra
  cái chết giả — `the_death_count_moves_on_a_new_death_only` chốt đúng điều đó.

  **Và cái bẫy thứ ba: lượt quay số phải có hạn, nhưng hạn đó phải là *tổng* chứ không phải *mỗi
  lượt*.** `open_standby` không có hạn tự nhiên nào: SYN tới một địa chỉ bị lọc được OS thử lại ~21 s,
  còn bắt tay TLS tới một chỗ nhận rồi im lặng chờ hết timer 10 s của chính nó. Cả hai đều dài hơn
  grace 8 s, nên không có hạn thì `rescue` nằm nguyên trong **một** lượt suốt cửa sổ: không tới được
  lượt hai, không bao giờ báo `exhausted`, và giữ `Arc<Tunnel>` mạnh đúng khoảng thời gian mà `Weak`
  của supervisor tồn tại để tránh.

  Bản đầu của bản sửa này đặt một hạn cho **mỗi lượt** và tự nó sai đúng một lượt:
  `0,25 s backoff + 4 s + 4 s + 2,5 s RESUME_TIMEOUT = 10,75 s` trên grace 8 s. Tệ hơn, không có
  hằng số-mỗi-lượt nào đúng cho mọi `with_max_attempts(n)`. Nên ngân sách là **một hạn chót armed một
  lần** ở đầu `rescue` (`RESCUE_BUDGET = 7,4 s`, tức `SWAP_GRACE` trừ 0,6 s biên), và mỗi lượt mua vé
  từ phần còn lại bằng `dial_cap`:

  * `dial_cap(còn lại, số lượt còn lại) = (còn lại − RESUME_TIMEOUT) / số lượt còn lại`. Phép trừ
    `RESUME_TIMEOUT` **không phải biên** — nhưng cũng không phải "giữ chỗ cho bắt tay", vì bắt tay đã
    được bảo vệ: `on_swap` đặt `handshaking` và arm grace thành `None`, nên một handshake đang chạy
    không bao giờ bị hạn chót cắt. Thứ **không** được bảo vệ là khoảnh khắc ngay trước đó: yêu cầu swap
    đi qua channel và `select!` của loop chọn trong các arm đã sẵn, nên một dial trả về ở giây cuối sẽ
    tranh turn với arm hạn chót — thua turn đó thì carrier **đã dial xong** vẫn thành `CarrierClosed`.
    Giữ lại một khoảng bằng `RESUME_TIMEOUT` làm câu "dial xong" suy ra được "còn chỗ để bàn giao".
    Phép chia theo số lượt còn lại là thứ khiến lượt đầu chậm không ăn hết vé của lượt hai.
  * Vì khoản chừa đó đã nằm **trong** ngân sách, bất đẳng thức đúng là `RESCUE_BUDGET ≤ SWAP_GRACE`;
    cộng thêm `RESUME_TIMEOUT` ở đây là đếm hai lần, đúng cái sai đã làm bản trước lệch.
  * Backoff nằm **trong** ngân sách, không cộng thêm: hạn chót armed trước vòng lặp nên `sleep` giữa
    hai lượt ăn đúng cửa sổ mà một lượt quay số ăn, và backoff cũng bị chặn còn nửa phần còn lại để
    không biến "thử lại" thành "bỏ trong lúc ngủ".
  * Vé dưới `MIN_DIAL` (1 s) thì `break` và báo **"hết ngân sách"**, không dial. Ngưỡng đó là thứ cho
    lý do này một nguyên nhân đọc được: không có nó, lượt cuối sẽ mua một socket token rồi trả về một
    *lỗi dial*, đọc ra như "node từ chối ta" trong khi sự thật là "không còn giờ". Hai chuyện đó có
    bước tiếp theo ngược nhau.

  Bốn test khoá số học (`a_rescue_fits_inside_the_grace_whatever_its_attempt_count`,
  `a_dial_cap_always_leaves_room_to_hand_the_carrier_over`, `each_of_two_attempts_gets_a_usable_ticket`,
  `a_large_attempt_count_shrinks_the_ticket_instead_of_overrunning`), nhưng số học không chứng minh
  hạn chót **có tác dụng**. Test hành vi là `a_standby_dial_that_never_answers_is_cut_so_the_rescue_still_ends`:
  node thật trên QUIC, transport dự phòng là một **hố đen** nhận TCP rồi không nói gì — đúng hình dạng
  một middlebox/captive portal, và là trường hợp mà một test trên kết nối bị từ chối không chạm tới vì
  lỗi trả về ngay. Test đòi `attempts == 2` và `exhausted == 1`. Bỏ hạn chót đi (`cap` thành 600 s) thì
  nó treo tới timeout 30 s: lượt một nuốt cả cửa sổ, tunnel chết mà không có phán quyết nào. Bỏ phép
  trừ `RESUME_TIMEOUT` trong `dial_cap` thì hai test số học đỏ, đúng chỗ "vé ăn cả phần bắt tay".

  Hai đường bỏ cuộc trước khi mở socket (tunnel đã dừng, hết ngân sách) ghi lý do qua `note_error`,
  **không** qua `note_attempt`: `attempts()` được định nghĩa là "số carrier đã dial" và các test failover
  đòi đúng một con số cho một cái chết, nên một đường chưa mở socket nào không được làm con số đó nhích —
  không thì "2 lượt dial" có thể có nghĩa "một lượt dial và một cửa sổ đã đóng". `exhausted()` cũng giữ
  nguyên nghĩa: lượt cứu bị loop kết thúc giữa chừng không phải lượt cứu đã tiêu hết vé.

### Triển khai node HK thật (`103.253.23.106`), kiểm TUN Windows và ba lỗi chỉ lộ trên mạng thật

Triển khai `mx-server` lên VPS Hồng Kông (`103.253.23.106`, UDP 443 + TCP 8443, chứng chỉ `CA:FALSE` pin qua `cert=` và `node-key` 32 byte, systemd `mx.service`) và phát hành node `hk-mx-1` qua `/opt/zpm-account-server` với cổng tương thích ngược (`clientSupportsMirage(req)` kiểm `User-Agent: 292VPN-Rust/<major>.<minor> >= 2.1` trên cả `/api/vpn/nodes` lẫn `nodesVersion` của `/api/vpn/heartbeat`, để client C# 1.5.x và Rust 2.0.x chỉ nhận 5 node cũ thay vì vấp ở node `mirage`, còn bản 2.1 nhận đủ 6 node).

Ba lỗi chỉ lộ ra khi chạy qua đường mạng thật và proxy SOCKS5 thật:

1. **Vòng tự ACK/retransmit vô hạn khi idle (`crates/engine/src/runtime.rs`).** `Control::Ack` và `Control::Sack` trước đây được phát qua `Session::issue` nên bản thân chúng cũng tiêu sequence, vào `SendRing` và đòi ACK lại. Khi tunnel đứng yên, hai đầu gửi ACK trả lời cho ACK của nhau ~15 gói/s, làm `last_in` liên tục bị đặt lại nên keepalive không bao giờ chạy và `rtt_samples` đứng ở 0. Sửa: `Ack`/`Sack` đi ngoài luồng (`Flags::REQUEUEABLE` tắt, không vào `SendRing`, không đẩy `apply_next` hay tăng `ack_pending`), còn `Hole`/retransmit vẫn hoạt động như cũ. Test: `two_idle_loops_do_not_ping_pong_acks_or_retransmit`, `an_unretained_ack_does_not_touch_apply_next_or_ack_pending`.
2. **Hạn truyền lại không được đặt lại khi ACK tiến từng phần (`Connection::note_acked`, RFC 6298 §5.3).** Khi tải một chiều 5–10 MiB từ HK, `SendRing` có vài record `Window` nằm nối tiếp nhau; khi peer ACK record cũ nhất và `ring_base()` nhích lên trong khi vẫn còn record mới hơn đang bay, `retransmit_at` vẫn giữ hạn cũ của record vừa được ACK nên record vừa phát lập tức bị truyền lại oan (2–14 lượt retransmit giả mỗi lượt tải 10 MiB). Sửa: `note_acked` đặt lại `retransmit_at = Some(now + sweep_interval())` mỗi khi `ring_base()` tiến lên và ring chưa rỗng. Sau khi cập nhật cả client lẫn `mx-server` trên HK, tải 10 MiB qua `hk-mx-1` đạt 12,7–16,9 MB/s với **0 retransmit / 0 fast_retransmit**. Test: `partial_ack_rearms_retransmit_deadline_for_remaining_records`.
3. **SOCKS5 `ATYP_DOMAIN` mất byte độ dài tên miền (`crates/mirage-client/src/lib.rs`).** `mirage-client` đọc byte độ dài tên miền từ socket nhưng quên đẩy byte đó vào `full` trước khi chuyển cho `mirage_socks5::parse_request`, khiến mọi kết nối `curl --socks5-hostname` (và trình duyệt/sing-box gửi tên miền thay vì IP) fail với `request hỏng`. Đã sửa và thêm test `socks5_domain_request_preserves_length_byte`.

Kiểm chứng hiện trường trên `103.253.23.106` (bản `--release`):

* **Đường tải & failover thật:** tải 16 MiB giữa chừng cắt UDP bằng tường lửa → supervisor đổi sang TCP 8443 trong ~17 ms, SHA256 khớp nguyên vẹn; `cargo xtask soak --failover 10` qua 6/6 test trong 80,8 s.
* **Chất lượng thoại M2 trên đường thật (300 gói 172 byte @ 50 pps tới `voice_echo_server.py:40444` trên HK):**
  * Trực tiếp (không tunnel, egress `42.117.88.14`): 300/300, loss 0%, p50 2,87 ms · p90 3,54 ms · p99 6,09 ms · max 10,12 ms · jitter 0,48 ms · >150 ms: 0.
  * Qua `hk-mx-1` QUIC (egress `103.253.23.106`): 300/300, loss 0%, p50 3,61–3,83 ms · p90 4,32–4,40 ms · p99 7,74–8,30 ms · max 8,96–11,04 ms · jitter 0,47–0,58 ms · >150 ms: 0 (phần cộng thêm của tunnel ở p50 ~0,8–1,0 ms, p99 ~1,7–2,2 ms).
  * Qua `hk-mx-1` TCP (egress `103.253.23.106`): 300/300, loss 0%, p50 3,28 ms · p90 3,78 ms · p99 8,72 ms · max 8,80 ms · jitter 0,44 ms · >150 ms: 0.
* **Đường TUN thật trên Windows (elevated `292vpn-svc` + Wintun):** kết nối `hk-mx-1` ở chế độ `all` cho egress `103.253.23.106`, ngắt về lại `42.117.88.14`; xác nhận `route_exclude_address` + `process_path_regex` chặn vòng lặp định tuyến/DNS; chạy soak 5 + 3 chu kỳ bật/tắt TUN sạch sẽ, 0 tiến trình `sing-box` rò rỉ.
* **Số đo `rtt.rs` trên đường thật:** qua keepalive trên `hk-mx-1`, `rtt_ms` đo được 33–45 ms, `rtt_rejected = 0`, `retransmits = 0` trong suốt phiên tải 10 MiB + thoại 300 gói.

Còn lại, xếp theo giá trị:

1. **Lane không tin cậy cho datagram ứng dụng** — một hạng record không vào ring và không tính vào
   điểm liên tục ở bên nhận. Sau bước trên thì p99 đã 17 ms (và trên đường thật HK thêm ~2 ms ở p99), tức cái giá của độ tin cậy không còn
   vượt ngân sách thoại; việc này chỉ còn đáng làm cho đường RTT lớn (vệ tinh, SEA↔EU), nơi một vòng
   báo-lỗ-trả-lời cỡ 60–250 ms vẫn đủ nuốt ngân sách jitter của RTP. Nó đổi nghĩa của cả tầng record:
   window chống trùng và credit hiện tại giả định mỗi record được áp dụng hoặc truyền lại, mà một gói
   ứng dụng tới hai lần còn khó chẩn đoán hơn tới muộn.
2. **Đo `rtt.rs` trên đường RTT lớn (SEA↔EU / mạng di động).** Trên node HK thật đã xác nhận `rtt.rs` đo được mẫu thực (33–45 ms, `rtt_rejected = 0`) và không nổ retransmit giả sau khi sửa `note_acked`; cái còn thiếu là dữ liệu từ tuyến đường >150 ms để đối chiếu ngưỡng `RTO_MIN` 200 ms ngoài loopback. `Kind::Probe` vẫn không có producer vì failover đi thẳng qua `CarrierHealth` (`CarrierController`/`Observation` giữ lại có chủ ý).

## 11. Việc kế tiếp

Đã xong từ mục này trước đây: nhúng tunnel vào daemon (1), config sing-box + golden
(2), bỏ đường WFP (3), để thư viện tự quay số (1 cũ — daemon giờ chỉ dịch `carriers()` sang
`Dial` rồi gọi `Tunnel::start` một lần, xem `mirage-client::Destination`), chở UDP qua tunnel
(xem mục UDP ở §10 — `socks5` + `mux` + `engine` + `mirage-client`, chín test e2e và hai phép đo
`mirage-client/tests/udp.rs`), và báo lỗ + phát lại tức thì (`Control::Sack` ở `wire`,
`Session::replay` ở `session`, `report_holes`/`replay_holes` ở engine — năm test wire, một session,
hai engine; số đo trước/sau ở §10). Một lượt dò lỗi sau đó nữa: `Malformed` được xử lý theo carrier
(`engine` + hợp đồng trong `transport`, hai test), bit phân mảnh bị từ chối ở header (một test wire),
`tcp.rs` chối độ dài dưới một record, `adopt` quên danh sách lỗ đã báo, và `relay::writequeue` bị xoá
vì không có ai gọi (code chết). Lượt sau đó cắt đuôi trễ: `rtt.rs` (Jacobson/Karels từ poke và báo
lỗ, `rto`/`sparse_rto`, bảy test) nối vào nhịp quét của loop (`Connection::sweep_interval`, bốn test),
`HOLE_REASK` cho báo lỗ là trạng thái chứ không phải sự kiện (một test), `Observation::UdpProbeFailed`
để một probe hỏng cắt chuỗi probe tốt (một test); p99 5% loss từ 140–204 ms xuống 16,5 ms, không còn
gói nào vượt 150 ms (§10). Lượt gần nhất đóng hai lỗ cùng lúc: node có khoá
(`Control::Hello` + `NodeKey`: năm test wire, sáu transport, mười loop) và node tự lọc đích
(`RelayPolicy`: mười test, chặn trước DNS lẫn sau DNS) — cộng `mirage://key=` ở `core` (sáu test
mới), CLI ở `mx-server`, dịch key ở daemon (hai test) và sáu test e2e trên QUIC thật ở
`crates/mx-server/tests/node_key.rs`. Xem §8 M2b. Lượt duyệt sau đó đi ngược đường teardown của một
luồng (`handle` → `mux` → `relay`): id đã reset phải nhả chỗ trong `max_streams`, dữ liệu tới cho relay
đã chết phải đóng luồng thay vì rơi im lặng, `wait_writable` phải phân biệt "chậm" với "chết", và chiều
ghi của relay UDP phải chịu cùng `UDP_IDLE` như hai chiều đọc — chín test mới, năm mục ở §10. Lượt sau
đi nốt đường *từ chối* (`accept_remote` → `refuse` → `pack`): `Open` bị chặn phải có `OpenErr` thay vì
30 s im lặng, câu trả lời đó không được đụng trạng thái địa phương, `OpenErr` phải trả chỗ trong
`max_streams`, phát lại không được xin chỗ mới, và một frame không gói nổi không được lấy record của
stream khác — tám test nữa, bốn mục nữa ở §10. Lượt kế đi đường *phát lại*: một bản `Open` trùng không
được mua thêm một lượt dial, `OpenOk` mất thì phải được trả lời lại, một lượt dial về muộn không được dựng lại luồng đã dỡ, và tunnel chết phải làm relay task
thoát thay vì ngủ mãi trên credit — bốn test nữa, ba mục nữa ở §10. Lượt kế nối M4: `Supervisor`
(`mirage-client/src/failover.rs`) + `Tunnel::start_supervised` + `MirageTunnel` ở daemon, bốn test e2e
trong `tests/supervisor.rs`, bốn test xếp hạng standby, và `cargo xtask soak --failover` — mục 2 dưới
đây đóng. Phần còn lại, xếp theo thứ tự đáng làm:

1. **Trần 1 stream, không phải trần vòng dùng chung.** Mục này từng ghi bốn stream chậm hơn
   một stream (19 so với 40 MB/s) là dấu hiệu một task loop phải xếp lượt. Đo lại ở `release`:
   65 / 108 / 79 / 96 MB/s cho 1/2/4/8 stream — tổng không giảm theo số stream, còn carrier
   DATAGRAM tự nó là 126 MB/s. Nên con số `dev` là chi phí AEAD và copy chưa tối ưu, không phải
   thiết kế. Việc còn lại ở tầng này: khoảng cách 65 → 126 MB/s của một stream là số bản sao
   mỗi record; chỉ đáng làm khi phép đo §10 hoặc số liệu trên node thật (mục 5) cho thấy nó cần.
2. **Nối failover thật (M4) — xong.** Bốn mảnh: `CarrierHealth` + `park`/`SWAP_GRACE` ở loop
   (engine), `adopt` nhận carrier lạ (engine), `TunnelConfig::open_standby` xếp hạng transport
   (client), và `Supervisor` đọc tín hiệu, quay số, `swap` (`crates/mirage-client/src/failover.rs`).
   Daemon nối qua `Tunnel::start_supervised` + `MirageTunnel` ở `manager.rs`; `check_engine_exit` vẫn
   là lưới cuối. Chi tiết thiết kế và ba cái bẫy (Weak thay vì Arc, ghi lại carrier sau swap, dỡ
   supervisor trước khi `try_unwrap`) ở §10. Đo: `tests/supervisor.rs` — năm test, gồm một test 1 MiB
   đang truyền thì carrier chết, một test chết hai lần liên tiếp để chốt rằng chặng sau tránh
   transport vừa chết, và một test bỏ-cuộc-đúng-một-lần (vòng quay nóng sau `exhausted`, §10). `cargo xtask soak --failover N` chạy đúng bộ đó ở `--release` với
   `MX_FAILOVER_ROUNDS=N`, và trên VPS HK thật (`103.253.23.106`) đã xác nhận cắt UDP 443 giữa lượt tải 16 MiB chuyển sang TCP 8443 trong ~17 ms với SHA256 nguyên vẹn. Còn lại ở mức hiện trường là tuyến RTT lớn (>150 ms) và NAT timeout di động dài giờ.

3. **Installer thật — đã biên dịch, và toàn bộ đường ký đã chạy thật.** `cargo xtask installer`
   chạy xong với Inno Setup 6 tìm thấy theo người dùng, ra `dist/292VPN-2.1.0-Setup.exe`
   (37 522 261 byte với bản dựng sau các bản vá ACK/RFC 6298/SOCKS5 và `libcronet.dll` 1.14.0 thật), và `xtask release` giờ băm + xác minh
   installer *trước* khi copy vào `release/` (test `an_unverifiable_installer_never_reaches_release_dir`
   giữ thứ tự đó). Ba bước còn lại đã chạy hết một lượt trên máy này bằng một chứng chỉ code-signing
   tự tạo (đã tin ở `CurrentUser\My`/`Root`, dọn lại sau): `sign` → signtool 10.0.26100 + timestamp
   thật → `WinVerifyTrust` → đọc lại thumbprint, rồi `release-manifest` sinh
   `release/292VPN-update-2.1.0.json` + `update/stable.json` + `SHA256SUMS.txt` với sha256 khớp
   `Get-FileHash` của file đã ký, và `signer_thumbprint` đọc từ chính PE. Thiếu
   `SIGN_CERT_THUMBPRINT`/`SIGN_TIMESTAMP_SERVER` thì cả hai lệnh dừng trước khi ghi gì.
   Chứng chỉ thật vẫn là thứ duy nhất phải thay.

   Lượt đó lộ ra một lỗ trong chính bước sinh manifest: `release-manifest` chỉ so installer với
   `SIGN_CERT_THUMBPRINT` — biến môi trường của người build — mà không so với chứng chỉ **client**
   tin, tức `installer/update_sources.json`. Ký bằng chứng chỉ khác thì manifest vẫn xanh, `release/`
   vẫn đầy đủ, và mọi máy từ chối cập nhật ở `Manifest::validate` ("thumbprint người ký không khớp")
   sau khi đã phát hành. Đó đúng là "bản release nửa vời trông như xong" mà cả module này tồn tại để
   chặn, chỉ khác là nó nằm ở file thứ hai. Giờ `generate` đọc file đó qua chính
   `vpn_api::updater::UpdateSources::parse` (cùng parser với lúc chạy, nên không lệch được) và từ chối
   khi hai thumbprint khác nhau — kiểm chứng ngược: installer ký `E7CB…` với
   `update_sources.json` ghi `9C82…` → `xtask: installer ký bởi E7CB… nhưng
   installer/update_sources.json chỉ tin 9C82…`, `release/` không được tạo. File thiếu, file không nêu
   signer, và file có `manifest_urls` ngoài danh sách (thứ `UpdateSources::parse` vứt bỏ lúc chạy) đều
   là lỗi chứ không phải "không có gì để so": ba test mới.
4. **`smoke-ipc` và `soak` trên máy có bản 2.0.** Daemon kiểm tra cả hai chiều — client chỉ tin service có *đúng image path* mà
   `install_dir()` của chính nó suy ra (`winsys/paths.rs`), và `trusted_clients()` chỉ nhận
   `ui_exe()`/`cli_exe()` cùng thư mục. Nên `target\debug\292vpnctl.exe` bị service ở
   `C:\Program Files\292VPN` từ chối, cả 9 lệnh IPC đều fail closed (hành vi đúng). Khi dừng service 2.0 và chạy elevated `292vpn-svc --console` cùng `292vpnctl`, toàn bộ đường TUN Windows thật (chế độ `all`, `hk-mx-1`, kiểm egress + soak 5+3 chu kỳ bật/tắt không rò `sing-box`) đã được xác minh, sau đó khôi phục lại `292VPNService` 2.0. Phần failover soak chạy độc lập bằng `cargo xtask soak --failover N` không đụng tới service đã cài.
5. **Node MIRAGE-X trên server tài khoản — đã phát hành `hk-mx-1` có gating phiên bản.** Phía client đã chốt (`vpn-api::issue_config` kiểm link ngay lúc phát, `parse_protocol_from_url` hỏi `Protocol::from_scheme`), và trên `/opt/zpm-account-server` (`103.253.23.106`) đã bật node `hk-mx-1` (`protocol: "mirage"`, `protocol_tag: "MX"`) kèm bộ lọc `clientSupportsMirage(req)` theo `User-Agent: 292VPN-Rust/<major>.<minor> >= 2.1` trên cả `/api/vpn/nodes` lẫn `nodesVersion` của `/api/vpn/heartbeat` để không phá client C# 1.5.x và Rust 2.0.x đang hoạt động.

   Hai đầu vẫn chặn sẵn: link thiếu `cert=` bị từ chối ngay khi import, và `MirageLink` không tự in key (`Debug` che, `redacted()` dành cho log/UI). Bước kế tiếp của hướng này, khi mở rộng nhiều node và nhiều user, là nhân bản `mx-server` sang các vùng còn lại (VN/SG/JP/US) và nâng từ node key dùng chung sang key theo thiết bị (`user_psk` của `docs/blue-team.md` §3.5 — `hello.rs` đã để sẵn chỗ bind thêm device id vào vùng ký mà không đổi máy trạng thái).
