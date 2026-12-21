# Publish 292VPN — quy trình chuẩn (đọc hết rồi hãy làm)

Tài liệu này là hợp đồng giữa các lần release. Những gì từng phải hỏi chủ dự án một lần
đã được ghi lại ở đây; **đừng hỏi lại**, hãy làm theo.

## 0. Các quyết định đã chốt — không cần xin lại

| Việc | Trả lời |
|---|---|
| Repo đích để publish | `keyesvn/292VpvRelease` — **repo PUBLIC** |
| Repo đó chứa gì | `update/stable.json` (kênh auto-update), `release/` (SHA256SUMS + manifest), `wpf/` (client C# 1.5.x), `account-server/` (server), `rust/` (workspace này) |
| Đẩy source lên repo public | **Đã duyệt, là quy ước.** Client C# và account-server đã nằm công khai ở đó từ trước. Không cần xác nhận lại từng lần. |
| Token GitHub | `E:\Python\292VPN\.env` → `GITHUB_TOKEN` (fine-grained PAT, có push `292VpvRelease`). Không in ra log. |
| Chứng chỉ ký | `CN=292VPN Local Trust`, thumbprint `9C82EE2CA3B31AD41A57C584D391610CF0F369DF`, nằm ở `CurrentUser\My`, có private key, hết hạn **2027-06-04** |
| Bắt buộc với installer | Ký + `WinVerifyTrust` phải chấp nhận, thumbprint khớp pin trong `installer/update_sources.json` |
| Thứ tự ghi lên kênh | **asset → release → `update/stable.json` cuối cùng** (đảo ngược = khách nhận URL chưa tồn tại) |
| Khách tự gỡ device binding | **Không.** Chỉ admin bấm Reset binding. Server chỉ đổi câu lỗi cho rõ |

## 1. Chuẩn bị version

Chỉ một chỗ thật sự phải sửa:

```
Cargo.toml  [workspace.package] version = "X.Y.Z"
```

Từ đó tự lan đi: `SERVICE_VERSION` (`env!(CARGO_PKG_VERSION)` ở `crates/svc/src/main.rs`),
FileVersion của 4 exe, tên installer (`292VPN.iss` đọc `GetVersionNumbersString("dist\292vpn-svc.exe")`),
User-Agent `292VPN-Rust/<ver>`, và manifest.

Hai chỗ hardcode còn lại cần nhìn khi bump:

- `crates/ui/ui/app.slint` → `app-version` / `service-version` (value hiển thị khi chưa đọc được từ daemon).
- `crates/ui/src/win.rs::display_version` — fallback đã đổi sang `env!("CARGO_PKG_VERSION")`, không còn chuỗi cứng.

Gate phía server: node mirage `hk-mx-1` chỉ mở cho UA `292VPN-Rust/(\d+)\.(\d+)` **>= 2.1**.
Bump patch (`2.1.1`, `2.1.2`) luôn an toàn; xuống `2.0.x` là tự cắt khách khỏi node.

## 2. Build và ký

```powershell
cd E:\Python\292VPN-X
cargo xtask third-party          # verify 4 gói pin: sing-box, libcronet, wintun, wireguard msi
cargo xtask stage --release      # -> dist/  (~3 phút)
$env:RELEASE_BUILD = '1'         # .env: RELEASE_BUILD
foreach ($f in 'dist\292vpn-svc.exe','dist\292vpn-ui.exe','dist\292vpnctl.exe','dist\tools\292VPN-VoiceProbe.exe') {
    cargo xtask sign $f          # có timestamp, tự verify lại thumbprint
}
cargo xtask installer            # ISCC đóng gói NGUYÊN dist/ — không build lại
cargo xtask sign dist\292VPN-<ver>-Setup.exe
cargo xtask release-manifest     # sinh release/292VPN-update-<ver>.json + update/stable.json + SHA256SUMS.txt
```

Viết `release/RELEASE-NOTES-<ver>.md` **trước** khi publish — script lấy nó làm notes cho release.

Kiểm tra chéo trước khi đẩy:

```powershell
cargo xtask verify dist\292VPN-<ver>-Setup.exe           # cần SIGN_CERT_THUMBPRINT để so cứng
(Get-FileHash dist\292VPN-<ver>-Setup.exe -Algorithm SHA256).Hash.ToLower()   # phải = sha256 trong stable.json
```

`cargo xtask installer` không restage, nên binary đã ký vẫn là binary vào installer. Muốn chắc
thì `Get-AuthenticodeSignature dist\*.exe` sau bước ký.

## 3. Publish

```powershell
Get-Content 'E:\Python\292VPN\.env' | ForEach-Object {
  if ($_ -match '^\s*GITHUB_TOKEN\s*=\s*(.+)$') {
    $env:GH_TOKEN = $Matches[1].Trim('"',"'"," "); $env:GITHUB_TOKEN = $env:GH_TOKEN
  }
}
gh auth setup-git                # credential helper cho git clone/push https
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Publish-Release.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Publish-Release.ps1
```

Script làm đúng ba việc theo thứ tự: tag + upload asset → clone repo, copy `update/stable.json`,
`release/SHA256SUMS.txt`, `release/292VPN-update-<ver>.json` → commit, push `main` → đọc lại raw.

Cùng repo đó cũng là nơi để source. Đẩy snapshot Rust lên `rust/` và làm tươi `account-server/`:

```powershell
$work = Join-Path $env:TEMP ('sync-' + [Guid]::NewGuid().ToString('N'))
git clone --depth 1 https://github.com/keyesvn/292VpvRelease.git $work
# git archive PHAI RA FILE, không được pipe thẳng sang tar: PowerShell 5.1 làm hỏng
# nhị phân trong pipeline (tar báo "Damaged tar archive (bad header checksum)" lặp lại,
# và vẫn exit 0 → rust/ im lặng trống mà script không chết).
$tar = Join-Path $env:TEMP 'rust-head.tar'
git -C E:\Python\292VPN-X archive --format=tar -o $tar HEAD
tar -xf $tar -C "$work\rust"
(Get-ChildItem "$work\rust" -Recurse -File).Count      # phai >= 200 (2.1.1 la 217)
# account-server/: CHỈ các file đã tồn tại trên repo + admin.css (xem mục 9)
foreach ($f in 'src/app.js','src/server.js','src/admin.css','test/server.test.js') {
  Copy-Item "E:\Python\292VPN\account-server\$f" "$work\account-server\$f" -Force
}
git -C $work add -A
git -C $work commit -F .commitmsg      # viet message bang WriteAllText UTF8Encoding($false)
git -C $work push origin HEAD:main
```

**Không bao giờ được đẩy lên GitHub:** `.env` (có mật khẩu VPS + token), `E:\Python\292VPN-X\checkpoints\`
(670 MB weights), `dist/`, `target/`, `release/`, `*.pfx`, `account-server/.sync-backup-*`,
`account-server/server.env`, `account-server/secrets/`.
`.gitignore` của cả hai repo đã chặn — sửa `.gitignore` thì phải giữ nguyên các dòng đó.

**Phạm vi publish của `account-server/`:** repo public chỉ chứa `README.md`, `compose.yaml`,
`src/{app.js,server.js,wireguard.js,admin.css}`, `test/`. Mấy file `admin.js`, `gpm.js`, `gpm.html`,
`telegram.js`, `security.js`, `database.js`, `dashboard-cache.js` **chưa từng công khai** → không tự ý
thêm vào, dù chúng có trong repo local. Đẩy chúng lên là mở toang sơ đồ admin panel cho kẻ tấn công mà
không ai yêu cầu. Muốn publish chúng thì phải được nói rõ một lần.

## 4. Nghiệm thu sau publish

```powershell
(Invoke-RestMethod 'https://raw.githubusercontent.com/keyesvn/292VpvRelease/main/update/stable.json')   # version?
gh api repos/keyesvn/292VpvRelease/releases/tags/292vpn-v<ver> | ConvertFrom-Json                       # asset.digest
curl.exe -sIL '<installer url>' | Select-String 'HTTP/|Content-Length'
```

Đạt khi: `live.version == ver`; GitHub tự tính `sha256:<digest>` **bằng đúng** sha trong manifest;
kích thước khớp `Content-Length`; installer trả 200.

`cdn.jsdelivr.net/gh/...` có thể còn trả bản cũ ~15 phút. **Không phải lỗi** — client thử
`raw.githubusercontent.com` trước (xem `installer/update_sources.json`).

## 5. Rollback

Kênh nằm trong git. Muốn lùi: sửa `update/stable.json` ở repo `292VpvRelease` trỏ về tag cũ rồi push;
asset cũ vẫn còn trên release cũ nên khách cài lại được. Installer đã cài trên máy khách thì phải để
updater thấy bản cao hơn — lùi kênh chỉ ngăn máy chưa cập nhật, không hạ cấp máy đã cập nhật.

## 6. Luồng server `account-server` (khác hẳn luồng client)

- VPS `103.253.23.106`, SSH **chỉ bằng key** `~/.ssh/id_ed25519` (password auth bị tắt).
- PowerShell phá quoting khi nhét `node -e "..."` qua ssh. Cách đúng: viết file `.sh`/`.py` → `scp` →
  `sed -i 's/\r$//' /tmp/x.sh` → `bash /tmp/x.sh`.
- Source chạy thật ở host: `/opt/zpm-account-server/src/` được bind-mount **read-only** vào
  container `zpm-account-server` (`/app/src`). Không `docker cp` vào được.
- Deploy = `scp` file mới → `cp` vào `src/` → `docker exec zpm-account-server node --check /app/src/app.js`
  → `docker restart zpm-account-server` (container rootfs read-only nhưng `node_modules` có sẵn
  trong image, còn host thì **không có node**).
- `admin.css` được đọc một lần lúc khởi động (`fs.readFileSync` ở `app.js:217`) → sửa CSS phải restart.
- DB: `/var/lib/docker/volumes/zpm-account-data/_data/accounts.sqlite`. Backup kiểu online trước khi ghi:
  `sqlite3 <db> ".backup '/root/accounts-before-<viec>-<timestamp>.sqlite'"`. Backup file code:
  `/root/app.js.bak-*`, `/root/admin.css.bak-*`.
- Restart ~7 s, `GRACE_SECONDS=86400` nên khách online tự hồi phục, không ai bị đăng xuất.

## 7. Hợp đồng API kích hoạt (để không tự phá)

- `POST /api/vpn/activate`: `key` 19–100 ký tự, `uid` **đúng 64 hex thường** (`^[a-f0-9]{64}$`),
  `sha256(key)` — **không** chuẩn hoá hoa/thường.
- `VPN_MAX_DEVICES=10`, vượt thì pending 10 phút, `LEASE_SECONDS=300`, `GRACE_SECONDS=86400`.
- UID đã bind cho account khác → `409` với message khởi đầu `device_bound:` **và chứa UID rút gọn**
  (`uidHint`), vì khách đọc lại nguyên văn và admin dán 8 ký tự đầu vào ô search của panel
  (`data-search` match chuỗi con, `admin.js:1363`). Đổi chuỗi này là đổi giao diện với client.
- Kiểm tra binding chạy **trước** khi tra key, và key giả cho ra **cùng đáp án** với key của account
  khác → endpoint không được thành oracle dò key. Test `292vpn: uid đã gắn máy khác trả 409...` giữ bất biến đó.
- UID cũ **phải** tái kích hoạt được đúng account của nó (test "hơn 10 máy sẽ pending..." bắt lỗi này).
- Client UID = `sha256(installation_id)`; `installation_id` cố ý không tạo lại khi đăng xuất, và
  `agentLogout` (`app.js`) chỉ revoke session — nên "Đăng xuất" không bao giờ gỡ binding.

## 8. Lệnh nghiệm thu nhanh

```powershell
cd E:\Python\292VPN\account-server; node --test test/server.test.js   # 93/93; dung node:sqlite builtin, khong can node_modules
cd E:\Python\292VPN-X; cargo test -p vpn-proto -p vpn-api -p vpn-svc; cargo clippy --workspace --all-targets -- -D warnings
```

Probe production không tiêu tốn key thật (ba nhánh phảiแยก được):

```
key gia + uid DA GANG  -> 409  {"error":"device_bound: ..."}
key gia + uid MOI      -> 403  {"error":"Key hoặc tài khoản không hợp lệ."}
uid sai dinh dang      -> 400  {"error":"UID không hợp lệ."}
```

## 9. Bẫy đã cắn

- **Pipe nhị phân trong PowerShell 5.1 hỏng im lặng.** `git archive HEAD | tar -x` sinh
  `Damaged tar archive (bad header checksum)` lặp vô hạn nhưng `$LASTEXITCODE` vẫn 0 → `rust/`
  rỗng mà script chạy tới tận push. Luôn dùng `git archive -o <file>` rồi `tar -xf <file> -C <dir>`,
  sau đó **đếm số file** trước khi commit.
- **`Out-File -Encoding utf8` (PS 5.1) nhét BOM vào đầu commit message** → subject thành
  `feat(...)` có ký tự vô hình. Viết file message bằng
  `[IO.File]::WriteAllText($path, $msg, (New-Object Text.UTF8Encoding($false)))`.
- **`.ps1` chứa tiếng Việt phải lưu UTF-8 **có BOM****. Windows PowerShell 5.1 đọc file không BOM như
  ANSI → ký tự vỡ, parser báo `Unexpected token`. Sửa xong kiểm tra `EF BB BF` ở 3 byte đầu.
- `$ErrorActionPreference='Stop'` + lệnh native viết stderr = **lỗi dừng**, kể cả `2>$null` hay `*> $null`.
  `gh release view` luôn in "release not found" ra stderr khi tag chưa tồn tại → phải hạ preference
  xuống `Continue` quanh phép thử rồi đọc `$LASTEXITCODE`.
- Repo local `E:\Python\292VPN` có origin `keyesvn/292VPN` **đã chết (404)**. Bản thật là
  `keyesvn/292VpvRelease`. Đừng tốn lệnh push vào origin đó.
- Repo `E:\Python\292VPN` có hàng chục file scratch không liên quan (ppt/video/ocr) đang untracked —
  chỉ `git add` đúng `account-server/` và `update/stable.json`, đừng `git add -A` ở đó.
- `E:\Python\292VPN-X` không có remote riêng; source của nó sống ở `rust/` trong repo release.

## 10. Nhật ký phát hành

| Bản | Ngày | Installer sha256 (12) | Tag | Ghi chú |
|---|---|---|---|---|
| 2.1.0 | 2026-12-13 | `1f81b686cf4c` | `292vpn-v2.1.0` | WinTun stale-adapter fix (`DIF_REMOVE` + timeout 45 s) |
| 2.1.1 | 2026-12-21 | `decabec7109b` | `292vpn-v2.1.1` | `ErrorCode::DeviceBound`, ngừng retry khi dính binding, đổi nhãn "Đăng xuất (máy vẫn còn gắn key)" |

### Ledger — lần publish 2.1.1 (2026-12-21)

| Where | Commit | Nội dung |
|---|---|---|
| `E:\Python\292VPN-X` (local, không remote) | `05890e2` | 45 file: WinTun + DeviceBound + PUBLISH.md + tooling |
| `E:\Python\292VPN` (local) | `c844b93` | `account-server` 4 file |
| `keyesvn/292VpvRelease` | `a0a575f` | publish kênh 2.1.1 (stable.json + manifest + SHA256SUMS) |
| `keyesvn/292VpvRelease` | `06386ba` | `account-server/` app.js+server.js+admin.css+test |
| `keyesvn/292VpvRelease` | `50dc65d` | `rust/` snapshot 217 file lần đầu |

Repo `E:\Python\292VPN` có `origin = keyesvn/292VPN` nhưng repo đó **404 — đã bị xoá**. Commit ở đó
chỉ có tính local; bản sao GitHub duy nhất là `292VpvRelease`.
