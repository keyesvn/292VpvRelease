# 292VPN-X

Thế hệ tiếp theo của 292VPN. Tunnel riêng tên **MIRAGE-X**, chạy trên TLS 1.3 và
QUIC, giữ nguyên hợp đồng IPC của bản 2.0.

## Đọc gì trước

| Tài liệu | Nội dung |
|---|---|
| [`docs/mirage-x.md`](docs/mirage-x.md) | **Đặc tả chốt.** Cái gì làm, cái gì không, và vì sao. |
| [`docs/red-team.md`](docs/red-team.md) | 15 finding phản biện bản nháp MIRAGE-X gốc. |
| [`docs/blue-team.md`](docs/blue-team.md) | Thiết kế kiến trúc lai MX1. |

## Trạng thái

M0, M1, M2 và M4 xong — đã triển khai node thật `hk-mx-1` (`103.253.23.106`, UDP 443 + TCP 8443) trên server tài khoản với cổng tương thích ngược cho client `292VPN-Rust >= 2.1` (client C# 1.5.x và Rust 2.0.x giữ nguyên 5 node cũ). Toàn bộ pipeline chạy thật qua cả SOCKS5 lẫn Wintun TUN Windows: daemon mở đường hầm, sing-box nhận config và đẩy lưu lượng vào cổng SOCKS5 của đường hầm, `mx-server` chở tới origin — **cả TCP lẫn UDP**.
`UDP ASSOCIATE` có relay riêng ở listener: mỗi đích một mux stream, mỗi datagram tự chở độ dài
của nó, nên STUN/RTP của WebRTC và origin HTTP/3 đi cùng đường hầm với máy khách thay vì lộ IP
gốc. Đo trên loopback: thêm 0,3 ms ở p50 và 50–70k gói/s khi burst; trên đường thật tới HK (300 gói 172 byte @ 50 pps): loss 0%, p50 3,61–3,83 ms (QUIC) / 3,28 ms (TCP) so với 2,87 ms trực tiếp, jitter 0,44–0,58 ms, 0 gói >150 ms. Giới hạn đã biết và đã đo —
datagram đi trên lane có trọng phát, nên một record mất từng khiến mọi gói sau nó chờ một
`RETRANSMIT_TIMEOUT`; bên nhận nay báo lỗ và nhắc lại lỗ khi chính lời báo bị mất, còn bên gửi phát
lại đúng record được gọi tên ngay trong vòng đó. Nhịp quét ring cũng không còn là hằng số: `rtt.rs`
đọc nó từ round trip mà tunnel tự đo, và `Ack`/`Sack` đi ngoài `SendRing` nên tunnel idle không tự ping-pong hay retransmit oan. Ở mất 5% record (loopback): p50 0,38 ms · p90 0,9 ms · p99 16,5 ms ·
max 17,3 ms, không gói nào quá 150 ms (lịch sử cùng phép đo: 645 ms trước khi có báo lỗ, 140 ms khi
report trượt trên timer 200 ms). Đủ cho RTP.
Xem §10 (mục UDP và mục triển khai HK). **864 test**,
clippy `-D warnings` sạch, 37/37 config sing-box 1.14 chấp nhận. Đường release đã chạy
khớp và đã ký thật một lượt bằng chứng chỉ tự tạo: `cargo xtask third-party && cargo xtask
stage --release && cargo xtask installer && cargo xtask sign dist/292VPN-2.1.0-Setup.exe &&
cargo xtask release-manifest` sinh ra installer có chữ ký `WinVerifyTrust` chấp nhận cùng
`release/292VPN-update-2.1.0.json` + `update/stable.json` + `SHA256SUMS.txt`. Chứng chỉ phát
hành thật là thứ duy nhất còn lại để ký bản phát hành công khai (§11 mục 3).

### Chẩn đoán "vì sao cuộc gọi không đi"

`292vpnctl why [app]` trả lời *nguyên nhân*, không phải phán quyết. Đường SOCKS5 trả cùng
một mã `0x01` cho cả "bị từ chối" lẫn "hết thời gian chờ", và Clash API trả 503 rỗng, nên
chỉ stderr của sing-box mới phân biệt được - vì vậy daemon tee stderr ra
`%ProgramData%\292VPN\logs\sing-box.log` (xoay vòng 8 MiB, giữ một thế hệ `.1`) và chạy phân
tích trong tiến trình service, nơi còn quyền đọc thư mục đó.

- Bỏ trống tham số: xếp hạng mọi tiến trình hỏng, tách *lỗi ra internet* khỏi *lỗi tới máy
  trong mạng nội bộ* (343 timeout Delivery Optimization của `svchost.exe` từng làm node trông
  hỏng khi nó không hỏng) và tách *lỗi trong tunnel* khỏi *lỗi `direct-out`* (Telegram hỏng
  trên mạng của người dùng, không phải qua node).
- Có tên app: đích nào hỏng, lý do engine ghi nguyên văn, tiến trình khác có hỏng cùng đích
  không, và luồng nào đã kết nối rồi bị đóng.
- TCP và UDP đếm riêng: một datagram UDP không có bắt tay để bị từ chối, nên "không có lỗi"
  trên WhatsApp không phải bằng chứng phần thoại đã chạy.
- `unparsed`/`unattributed` khác 0 được in thành cảnh báo và ghi log: đó là lỗi của công cụ,
  và một dòng bị bỏ im lặng sẽ khiến báo cáo báo thiếu so với thực tế.


```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo xtask check-singbox
```

Số đo trên máy này (loopback), không phải số suy ra. Cột `release` là bản dựng thật (cùng
codegen với `xtask stage`), cột `dev` là vòng test chạy mỗi lần sửa; đơn vị MB/s, cặp số là
QUIC · TCP.

| Tầng | `dev` | `release` |
|---|---|---|
| TCP loopback thô | 100 | 132 |
| QUIC stream (không MIRAGE-X) | 78 | 178 |
| TLS 1.3 + PQ, trần carrier TCP | 58 | 71 |
| QUIC DATAGRAM, trần carrier | 51 | 126 |
| Đường hầm MIRAGE-X, 1 stream | 39.8 · 42.2 | 65.0 · 55.4 |
| Đường hầm, 4 stream | 19.0–19.7 · 35.6–38.1 | 79.3 · 53.1 |
| Đường hầm, 8 stream | 19.2 · — | 96.3 · 56.3 |
| sing-box → đường hầm, 1 stream | 10–11 | 10.7–12.8 |
| sing-box → đường hầm, 4 stream | 42–45 | 46.5–48.5 |

Hai dòng sing-box là trần thật của chuỗi sản phẩm: xếp sing-box trước đường hầm thì một luồng chỉ
đạt ~12 MB/s dù đường hầm tự nó chạy 65, và con số đó gần như không đổi giữa hai profile — phần
mất nằm ở inbound `mixed` relay trong userspace, không ở engine. Cột `dev` chỉ là chặn dưới: bốn
stream trông chậm hơn một stream ở đó, và đó là chi phí chưa tối ưu của AEAD cùng bản sao record,
không phải thiết kế.

Đường UDP (datagram 64 byte, một luồng, loopback, `release`): không đường hầm p50 0,07 ms · p99
0,13 ms; qua đường hầm khi đường sạch 0,38 ms · 0,79 ms; khi carrier nuốt 5% record thì 0,39 ms ·
15,4 ms ở p90 · 17,0 ms ở p99 · 63 ms cao nhất, và **0/400** gói vượt 150 ms. Con số cũ trước khi
có báo lỗ là 139 ms · 271 ms · 645 ms với 178/400 gói vượt ngưỡng: lỗ vẫn còn, chỉ khác là bên nhận
nay nói tên record thiếu nên bên gửi lấp nó trong một vòng thay vì chờ `RETRANSMIT_TIMEOUT` rồi lần
vào từ đầu ring. Burst 2000 gói: ~64 000 gói/s, p99 8,5 ms.

Mọi con số ở bảng đều đến từ bốn nhóm test bị `#[ignore]` — `ceiling.rs` cho bốn tầng dưới,
`throughput.rs` cho đường hầm, `udp.rs` cho datagram, `singbox_end_to_end.rs` cho cả chuỗi. Chạy bằng:

```
cargo test -p mirage-client --test throughput -- --ignored --nocapture
cargo test -p mirage-client --test ceiling   -- --ignored --nocapture
cargo test --release -p mirage-client --test udp -- --ignored --nocapture
cargo test -p vpn-svc --test singbox_end_to_end -- --ignored --nocapture
```

Thêm `--release` vào đầu mỗi lệnh để lấy cột `release`. `throughput.rs` nhận `MX_STREAMS` và
`MX_TOTAL` (MiB mỗi stream) cho phép đo scaling.

Failover có bộ soak riêng, chạy được cả trên máy đã cài bản 2.0 vì nó không mở pipe:
`cargo xtask soak --failover 50` dựng node thật trên cả hai carrier, giết QUIC giữa phiên, đòi
phiên sang TCP mà stream cũ còn nguyên byte, rồi đòi bảng phiên của node rỗng sau mỗi vòng.

Chạy thử tay, không cần daemon:

```
cargo run -p mx-server    -- --udp 0.0.0.0:443 --tcp 0.0.0.0:443
cargo run -p mirage-client -- --server <ip>:443 --listen 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

`mx-server` không có `--cert/--key` thì tự sinh chứng chỉ tự ký. Khi đó client nên chạy
với `--pin <file>` — file là chứng chỉ leaf dạng DER; không có `--pin` thì binary này chấp
nhận mọi chứng chỉ và in cảnh báo (đường chỉ dành cho phát triển). Daemon thì khác: node
`mirage://` thiếu `cert=` bị từ chối ngay khi import và không bao giờ quay số, vì một tunnel
không xác thực là một tunnel đứng giữa toàn bộ lưu lượng.

`cert=` chỉ nói client đang nói với đúng máy, không nói **ai** đang nói với máy đó, và node
không tự giới hạn đích. Hai cờ còn lại đóng hai chỗ hở đó:

```
# Linux (node thường đặt trên VPS)
cargo run -p mx-server -- --udp 0.0.0.0:443 --tcp 0.0.0.0:443 \
    --node-key $(openssl rand -hex 32) --public-host node.example.com --print-link
```

```powershell
# PowerShell — lấy ngẫu nhiên từ CSPRNG, không phải Get-Random
$b = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$key = -join ($b | ForEach-Object { '{0:x2}' -f $_ })
cargo run -p mx-server -- --node-key $key --public-host node.example.com --print-link
cargo run -p mirage-client -- --server <ip>:443 --listen 127.0.0.1:1080 --node-key $key
```

`--node-key` bắt client chứng minh biết key trong record điều khiển đầu tiên của phiên
(`Control::Hello`), buộc vào session id, carrier và attach key của chính bắt tay đó; không
đúng thì node **đóng carrier, không trả lời một byte nào** — kẻ quét cổng không học được gì
thêm từ việc bị từ chối, và "không key" với "sai key" cho cùng một kết quả quan sát được.
`--print-link` in ra nguyên `mirage://host:port?cert=…&key=…` để phát cho người dùng.
Mặc định node chỉ relay tới địa chỉ công khai: loopback, link-local, CGNAT, ULA, multicast và
`0.0.0.0/8` bị chặn **trước khi DNS chạy** và kiểm lại từng địa chỉ DNS trả về, nên
`169.254.169.254` không tới được bằng cách trỏ một tên vào nó. `--allow-private` và
`--allow-loopback` là hai cách duy nhất nới, dùng cho node đặt trong mạng nội bộ có chủ đích.

Node `hk-mx-1` (`103.253.23.106`) đã chạy thật và được phát hành qua server tài khoản cho client `292VPN-Rust >= 2.1`; các bước mở rộng tiếp theo (nhân bản thêm vùng, `user_psk` theo thiết bị, ký phát hành bằng chứng chỉ thật) được ghi ở mục 11 của đặc tả.

## Cấu trúc

```
crates/wire          mirage-wire       định dạng record, seq, replay, ring, carrier, pad, attach
crates/session       mirage-session    vòng đời record, chống trùng, chuyển carrier
crates/transport     mirage-transport  adapter quinn (QUIC) và tokio-rustls (TLS/TCP)
crates/mux           mirage-mux        nhiều luồng trên một phiên, credit theo luồng
crates/relay         mirage-relay      bơm byte socket↔tunnel, half-close, kẹp read theo credit
crates/socks5        mirage-socks5     mặt tiền SOCKS5 trên loopback cho sing-box
crates/engine        mirage-engine     loop runtime: tunnel + attach/resume + registry
crates/mx-server     mx-server         phía nghe, QUIC và TCP dùng chung một registry
crates/mirage-client mirage-client     phía gọi, lib + binary đối chứng
crates/proto         vpn-proto         hợp đồng IPC với UI, giữ nguyên từ 2.0
crates/core          vpn-core          dựng config sing-box, parse share link và mirage://
crates/singbox       vpn-singbox       spawn sing-box, theo dõi sức khoẻ, đọc số liệu
crates/winsys        vpn-winsys        pipe, service, quyền, dpapi, dọn filter bản cũ
crates/api           vpn-api           client HTTP tới máy chủ 292, updater
crates/svc           292vpn-svc        daemon: giữ đường hầm + engine, máy trạng thái, pipe
crates/ctl           292vpnctl         CLI của cùng hợp đồng IPC
crates/ui            292vpn-ui         Slint tray + cửa sổ, không cần admin
crates/xtask         xtask             build · stage · installer · sign · soak
```

## Những điều không nằm trong đây

Bản MIRAGE-X gốc đề xuất tự viết handshake Noise, AEAD riêng, eBPF/XDP và đệm toàn
bộ. Không cái nào có mặt, mỗi cái vì một lý do kỹ thuật cụ thể — xem mục 1 của
`docs/mirage-x.md`.

Kill-switch WFP cũng bị bỏ: lưu lượng đi qua ranh giới SOCKS5 loopback mà sing-box
đã kiểm soát. Trường `kill_switch` trong `Snapshot` và lệnh `KillSwitchReset` được
giữ lại trong hợp đồng IPC để UI đã cài không vỡ, nhưng daemon không thi hành.
`--purge-filters` vẫn còn và vẫn gỡ filter — đó là dọn dẹp xác của 1.5.x/2.0, không phải
thi hành.
