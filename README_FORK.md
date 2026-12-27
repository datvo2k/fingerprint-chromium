# Custom Browser

Fork của fingerprint-chromium trên nền ungoogled-chromium. Mỗi danh tính có fingerprint, data-dir và endpoint WireGuard riêng, chạy trong network namespace riêng.

> **Trạng thái:** M1 (launcher, mạng, pool endpoint) đã có code và test trong Docker, xem [docs/launcher.md](docs/launcher.md). M2 trở đi chưa làm. Trong mục 9, `rotate` và `disk` chưa có.

## Mục lục

1. [Mục tiêu và phạm vi](#1-mục-tiêu-và-phạm-vi)
2. [Quyết định thiết kế](#2-quyết-định-thiết-kế)
3. [Kiến trúc](#3-kiến-trúc)
4. [Cấu trúc repo](#4-cấu-trúc-repo)
5. [Yêu cầu môi trường](#5-yêu-cầu-môi-trường)
6. [Đặc tả persona](#6-đặc-tả-persona)
7. [Đặc tả mạng](#7-đặc-tả-mạng)
8. [Đặc tả fork Chromium](#8-đặc-tả-fork-chromium)
9. [Đặc tả launcher](#9-đặc-tả-launcher)
10. [Kế hoạch theo mốc](#10-kế-hoạch-theo-mốc)
11. [Kiểm thử](#11-kiểm-thử)
12. [Bảo mật](#12-bảo-mật)
13. [Rủi ro](#13-rủi-ro)
14. [Bảo trì](#14-bảo-trì)
15. [Việc cần chốt](#15-việc-cần-chốt)

## 1. Mục tiêu và phạm vi

### Mục tiêu

- Mỗi danh tính (identity) là một bộ nhất quán: seed, persona, data-dir và endpoint WireGuard.
- Xoay nghĩa là **chuyển sang danh tính khác**. Danh tính cũ được giữ nguyên và mở lại được.
- Quản lý tới 200 endpoint WireGuard.
- Tunnel chết thì browser mất mạng, không rò IP thật.
- Lên version Chromium mới mà ít phải sửa tay.

### Không làm

- Không sửa TLS và HTTP/2. Giữ nguyên hành vi của Chromium cùng version.
- Không nhúng WireGuard vào browser.
- Không đổi MAC từ trong browser. Website không thấy MAC, việc này chỉ có ý nghĩa trong LAN.
- Không giả OS khác ở bản đầu.
- Không tự giải CAPTCHA.
- Không tự động xóa data-dir.

### Phạm vi sử dụng

Dùng cho nghiên cứu privacy, kiểm thử hệ thống của mình, hoặc pentest có ủy quyền bằng văn bản. Khi pentest, ghi rõ dải IP thoát và việc xoay IP trong phạm vi đã thỏa thuận.

## 2. Quyết định thiết kế

| # | Quyết định | Lý do |
|---|---|---|
| Q1 | Fork bộ patch của fingerprint-chromium | Đã có sẵn 22 patch fingerprint, giấy phép BSD 3-Clause |
| Q2 | Lấy ungoogled-chromium làm nền, port patch fingerprint lên trên | Nền này theo kịp Chrome stable, fingerprint-chromium thì không (xem dưới) |
| Q3 | Linux x86-64 trước | Có network namespace, WireGuard trong kernel |
| Q4 | Launcher viết bằng Go | Một binary, dễ quản lý tiến trình |
| Q5 | WireGuard + netns ở tầng OS | Kill switch có sẵn nhờ không có đường mạng khác |
| Q6 | Chỉ dựng tunnel cho danh tính đang chạy | Không giữ 200 interface cùng lúc |
| Q7 | Giữ toàn bộ data-dir, gắn chặt với seed, persona, endpoint | Cookie cũ đi với fingerprint mới dễ bị nhận ra |
| Q8 | Launcher dịch persona thành các cờ có sẵn của fork | Không thêm hệ thống config riêng, giảm công rebase |
| Q9 | Config sai thì dừng | Tránh âm thầm lộ giá trị thật |

### Hiện trạng fingerprint-chromium

Kiểm tra ngày 2026-12-27:

| | Version |
|---|---|
| Chrome stable (Linux) | 159.0.8154.112 |
| ungoogled-chromium | 159.0.8154.112 |
| fingerprint-chromium, binary mới nhất | 158.0.8127.107 |
| fingerprint-chromium, **source mới nhất** | **150.0.7871.186** |

Tác giả chủ động phát hành source trễ một version so với binary, và không phải version Chromium nào cũng có bản tương ứng. Hệ quả:

- Fork nguyên tag 150 là dùng browser thiếu rất nhiều bản vá bảo mật. **Không làm vậy.**
- Binary 158 dùng được để thử M1, nhưng không tự kiểm chứng được mã nguồn và đã chậm một version.
- Từ M2 trở đi, tự port patch lên ungoogled-chromium mới nhất. Source 159 của tác giả chỉ để đối chiếu khi có.

### Kết quả áp thử patch 150 lên 159

Đã tải các file liên quan của Chromium 159, áp patch ungoogled cho các file đó, rồi áp patch fingerprint của tag 150. Đây chỉ là kiểm tra việc áp patch, **chưa biên dịch**.

| Patch | Hunk lỗi / tổng | Xử lý |
|---|---|---|
| `002-user-agent` | 5 / 19 | Sửa tay |
| `003-audio` | 3 / 3 | Sửa tay |
| `012-canvas-get-image-data` | 5 / 9 | Sửa tay |
| `013-canvas-toDataURL` | 1 / 3 | Sửa tay |
| `014-client-rects` | 2 / 13 | Sửa tay |
| `015-canvas-measure-text` | 1 / 1 | Sửa tay |
| `018-timezone` | 1 / 4 | Sửa tay, hoặc bỏ patch và dùng biến `TZ` |
| `001-disable-runtime.enable` | chưa thử | Nằm trong repo V8 riêng |
| 14 patch còn lại | 0 | Áp được, cần biên dịch và test |

Tổng cộng 18 trên 130 hunk đã thử bị lỗi, thuộc 7 patch.

## 3. Kiến trúc

```text
┌─────────────────────── user thường ───────────────────────┐
│ browserctl (Go)                                           │
│  ├─ Identity store   seed, persona, data-dir, endpoint    │
│  ├─ Endpoint pool    200 endpoint, health, lease          │
│  ├─ Persona engine   validate, dịch sang cờ Chromium      │
│  ├─ Rotator          máy trạng thái                       │
│  └─ Runner           mở, theo dõi, dọn browser            │
│         │                                                 │
│      SQLite (metadata, không chứa private key)            │
└───────────────┬───────────────────────────────────────────┘
                │ chỉ gửi ID, không gửi đường dẫn
┌───────────────▼────────── root ───────────────────────────┐
│ browser-nethelper                                         │
│  ├─ giữ config WireGuard                                  │
│  ├─ tạo/xóa netns và interface                            │
│  └─ vào netns, hạ quyền về user gọi, exec browser         │
└───────────────┬───────────────────────────────────────────┘
                │
┌───────────────▼── netns của danh tính (chỉ có lo + wg) ───┐
│ Chromium fork                                             │
│   --fingerprint=<seed> --timezone=... --user-data-dir=... │
└───────────────────────────────────────────────────────────┘
```

Socket UDP đã mã hóa của WireGuard nằm ở namespace của host. Bên trong netns chỉ thấy interface `wg`.

## 4. Cấu trúc repo

```text
.
├── README.md
├── chromium/
│   ├── UPSTREAM                # tag ungoogled-chromium, tag nguồn của patch
│   ├── flags.gn                # phần thêm so với ungoogled
│   └── patches/
│       ├── series
│       ├── imported/           # từ fingerprint-chromium, đã port
│       └── local/              # patch tự viết
├── cmd/
│   ├── browserctl/
│   ├── browser-nethelper/      # setuid root
│   └── browser-netprobe/       # kiểm tra DNS, IP thoát trong netns
├── internal/
│   ├── identity/
│   ├── endpoint/               # pool, health, lease, chọn endpoint
│   ├── persona/
│   ├── wireguard/              # parse và validate config
│   ├── netns/
│   ├── rotate/
│   └── runner/
├── personas/                   # mẫu máy thật
├── schema/persona.schema.json
├── scripts/                    # sync-upstream, apply, build, package
├── third_party/LICENSES/       # giữ thông báo bản quyền gốc
└── tests/
    ├── pages/                  # trang test tự host
    ├── golden/                 # fingerprint chuẩn theo version
    └── leak/
```

Dữ liệu lúc chạy nằm ngoài repo:

```text
/var/lib/custom-browser/wg/<endpoint-id>.conf   root:root 0600
~/.local/share/custom-browser/
├── state.db
└── identities/<identity-id>/                   0700
    ├── identity.json
    └── data/                                   # --user-data-dir
```

## 5. Yêu cầu môi trường

### Máy build

| | Tối thiểu | Khuyên dùng |
|---|---|---|
| CPU | x86-64 | 16 core trở lên |
| RAM | 16 GB + swap | 32–64 GB |
| Đĩa trống | 100 GB | 200 GB NVMe |
| OS | Ubuntu được Chromium hỗ trợ | Cùng loại, chạy trong container/VM riêng |

### Máy chạy

- Linux có module `wireguard`
- `iproute2`, `wireguard-tools`
- Go (chỉ cần khi build launcher)
- `tcpdump` và Playwright (cho kiểm thử)

### Sandbox của Chromium

Một số bản Ubuntu mới dùng AppArmor chặn user namespace không đặc quyền. Bản Chromium tự build có thể báo lỗi sandbox khi khởi động. Cách xử lý đúng là thêm AppArmor profile cho đường dẫn binary, hoặc cài `chrome-sandbox` dạng setuid. **Không dùng `--no-sandbox`.**

## 6. Đặc tả persona

### Ví dụ

```json
{
  "schema_version": 1,
  "id": "linux-desktop-01",
  "platform": "linux",
  "hardware": {
    "concurrency": 8,
    "device_memory_gb": 16
  },
  "screen": {
    "mode": "native"
  },
  "locale": {
    "timezone": "Asia/Ho_Chi_Minh",
    "languages": ["vi-VN", "vi", "en-US", "en"]
  },
  "disable_spoofing": ["gpu", "canvas", "audio", "clientrects"]
}
```

Seed nằm trong danh tính, không nằm trong persona. Nhiều danh tính có thể dùng chung một mẫu persona.

### Ánh xạ sang cờ

| Persona | Cờ của fork |
|---|---|
| seed của danh tính | `--fingerprint` |
| `platform` | `--fingerprint-platform` |
| `hardware.concurrency` | `--fingerprint-hardware-concurrency` |
| `hardware.device_memory_gb` | `--fingerprint-memory` |
| `locale.timezone` | `--timezone`, đồng thời đặt biến `TZ` |
| `locale.languages` | `--lang`, `--accept-lang` |
| `disable_spoofing` | `--disable-spoofing` |

Những điểm cần biết, rút ra từ việc đọc patch 150:

- **Luôn truyền CPU và RAM.** Với Linux và Windows, nếu bỏ trống, fork tính hai giá trị này riêng rẽ từ seed nên có thể ra cặp không hợp lý.
- **Cờ màn hình chưa có tác dụng.** `--fingerprint-screen-width`, `--fingerprint-screen-height` và `--fingerprint-device-scale-factor` có được khai báo, nhưng không patch nào dùng tới. Cần tự viết patch.
- **Noise canvas không tách theo site.** Cùng seed thì mọi site thấy cùng kiểu noise. Hai site hợp tác với nhau có thể nhận ra cùng một danh tính.
- **Giá trị cờ không được kiểm tra kỹ trong C++.** Launcher phải validate, vì giá trị sai có thể làm renderer crash.

### Quy tắc validate

1. Seed từ 1 đến 2147483647. Patch `002` đọc seed bằng `int`, nên seed lớn hơn mức này đều cho cùng một version.
2. `platform` khớp OS thật của máy chạy.
3. `concurrency` và `device_memory_gb` thuộc danh sách cặp cho phép.
4. Timezone hợp lệ theo IANA và thuộc quốc gia của IP thoát.
5. Mục trong `disable_spoofing` thuộc: `font`, `audio`, `canvas`, `clientrects`, `gpu`.
6. Có trường lạ hoặc sai `schema_version` thì báo lỗi.

### Cấu hình mặc định

Bản đầu tắt giả GPU, canvas, audio và clientrects như ví dụ trên. Bật từng mục khi test cho thấy kết quả tốt hơn giá trị thật. Lưu ý: khi các mục này tắt, **các danh tính trên cùng máy sẽ có chung giá trị phần cứng** và có thể bị liên kết với nhau. Đây là đánh đổi cần đo ở M4, không phải mặc định vĩnh viễn.

## 7. Đặc tả mạng

### Trình tự dựng tunnel

Đây là bản tham chiếu, helper phải làm đúng thứ tự này. Địa chỉ và DNS lấy từ file config.

```bash
#!/usr/bin/env bash
# Chạy bằng root. Ví dụ:
#   ./up.sh 3fa91c07 /var/lib/custom-browser/wg/3fa91c07.conf 10.2.0.2/32 10.2.0.1
set -euo pipefail
NAME="$1"; CONF="$2"; ADDR="$3"; DNS="$4"
IF="wg-$NAME"

# 1. File cấu hình /etc riêng cho netns
install -d -m 0755 "/etc/netns/$NAME"
printf 'nameserver %s\n' "$DNS" > "/etc/netns/$NAME/resolv.conf"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' \
  > "/etc/netns/$NAME/nsswitch.conf"

# 2. Tạo interface ở host để socket mã hóa nằm ngoài netns
ip netns add "$NAME"
ip link add "$IF" type wireguard
wg setconf "$IF" <(wg-quick strip "$CONF")

# 3. Chuyển vào netns rồi mới gán địa chỉ và route
ip link set "$IF" netns "$NAME"
ip -n "$NAME" addr add "$ADDR" dev "$IF"
ip -n "$NAME" link set lo up
ip -n "$NAME" link set "$IF" mtu 1420 up
ip -n "$NAME" route add default dev "$IF"
```

Dọn dẹp: đóng hết tiến trình trong netns, `ip netns del <tên>`, rồi xóa `/etc/netns/<tên>`.

### Vì sao cần `nsswitch.conf` riêng

Network namespace không cô lập Unix socket dạng file. Nếu host dùng `nss-resolve`, truy vấn DNS có thể đi qua socket của `systemd-resolved` và **ra ngoài tunnel**. `ip netns exec` sẽ bind-mount các file trong `/etc/netns/<tên>/` đè lên `/etc`, nên dòng `hosts: files dns` buộc hệ thống dùng đúng DNS của tunnel. `nscd` cũng gây vấn đề tương tự: tắt nó hoặc che socket của nó.

### Validate config WireGuard

- Chỉ nhận các khóa cần thiết trong `[Interface]` và `[Peer]`.
- **Từ chối `PreUp`, `PostUp`, `PreDown`, `PostDown`**, vì đây là lệnh shell chạy bằng root.
- Bắt buộc `AllowedIPs` có `0.0.0.0/0`.
- Có địa chỉ IPv6 thì thêm route `::/0`. Không có thì để netns không có route IPv6.
- Tên netns và interface dùng ID 8 ký tự hex của endpoint (`wg-3fa91c07`), vì tên interface Linux tối đa 15 ký tự.
- 200 config được phép trùng địa chỉ nội bộ, vì mỗi config chạy trong netns riêng.

### Kiểm tra trước khi mở browser

1. Gửi một request nhỏ trong netns để kích hoạt handshake.
2. `latest-handshakes` khác 0 và còn mới.
3. IP thoát khác IP thật của host.
4. DNS phân giải được qua server của tunnel.
5. Quốc gia của IP thoát khớp persona (tra bằng database GeoIP cục bộ).

Trượt bước nào thì không mở browser.

### MAC address

Tùy chọn, mặc định tắt. Chỉ làm khi kết nối LAN, không làm khi xoay danh tính:

```ini
# /etc/NetworkManager/conf.d/mac.conf
[device]
wifi.scan-rand-mac-address=yes

[connection]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=random
```

Không bật trên VM cloud hoặc khi đang quản trị máy qua SSH.

## 8. Đặc tả fork Chromium

### Thứ tự áp patch

```text
Chromium <version>
  → ungoogled-chromium (cùng version)
  → patches/imported   (từ fingerprint-chromium, đã port)
  → patches/local      (tự viết)
```

### Quyết định với từng patch

| Patch | Quyết định | Ghi chú |
|---|---|---|
| `000`, `025` switches | Giữ | Nền cho các patch khác |
| `002` user agent, client hints | Giữ | Mặc định không đổi OS |
| `003` audio | Giữ, mặc định tắt | |
| `005` CPU, RAM | Giữ | |
| `006`, `016`, `020` WebGL | Giữ, mặc định tắt | `006` dài khoảng 3000 dòng, cần review kỹ |
| `007` font | Giữ | |
| `012`, `013`, `015`, `021`–`024` canvas | Giữ, mặc định tắt | Gộp lại sau khi ổn định |
| `014` client rects | Giữ, mặc định tắt | |
| `018` timezone | Thử bỏ | Dùng `TZ` nếu test đạt |
| `008` shadow root | **Bỏ** | Thêm thuộc tính `fakeShadowRoot` mà trang web nhìn thấy được, tự làm lộ fork |
| `001`, `009`, `010` automation | Chưa đưa vào | Chỉ xét khi cần tự động hóa ở M4 |

### Patch tự viết

| Patch | Mục đích | Mốc |
|---|---|---|
| `local/0001-validate-switches` | Giá trị cờ sai thì browser process dừng với thông báo rõ ràng | M2 |
| `local/0002-screen` | Màn hình và DPR, khớp với media query và kích thước cửa sổ | M4 |
| `local/0003-per-site-noise` | Tách noise theo site | M4 |

Công thức cho noise theo site:

```text
site_key = HMAC-SHA256(seed, "site" || top_level_site)
noise    = HMAC-SHA256(site_key, api_name || input_digest)
```

Cùng seed, site và đầu vào thì ra cùng kết quả. Iframe dùng site của trang trên cùng.

### Build

- Theo quy trình build của ungoogled-chromium cho Linux, dùng `flags.gn` của họ làm gốc.
- Chỉ thêm cờ khi có lý do ghi trong `chromium/flags.gn`.
- Kiểm tra codec: danh sách codec cũng là một phần của fingerprint.

### Quy ước

- Mỗi commit port đúng một patch, ghi rõ tag nguồn và phần đã sửa.
- Giữ file `LICENSE` và thông báo bản quyền gốc của các dự án.
- Không có `--fingerprint` thì hành vi phải giống ungoogled-chromium cùng version.
- Kiểm tra trang chính, iframe, dedicated/shared/service worker và `OffscreenCanvas`.

## 9. Đặc tả launcher

### Lệnh

```text
browserctl endpoint import <thư-mục>
browserctl endpoint list [--country <mã>] [--healthy]
browserctl endpoint check [--all | <id>]
browserctl endpoint disable <id>

browserctl identity create [--persona <id>] [--country <mã>] [--label <tên>]
browserctl identity list
browserctl identity delete <id>          # hỏi xác nhận, không có xóa hàng loạt

browserctl run <identity>
browserctl stop <identity>
browserctl rotate [--country <mã>] [--to <identity>]
browserctl disk                          # dung lượng từng danh tính
browserctl cleanup                       # dọn netns, không đụng data-dir
```

### Pool 200 endpoint

`endpoint import` đọc cả thư mục `.conf`, validate từng file và chuyển cho helper lưu. File lỗi thì bỏ qua và liệt kê lý do, không làm hỏng cả lô.

Metadata trong SQLite:

| Trường | Ý nghĩa |
|---|---|
| `id` | 8 ký tự hex, dùng để đặt tên netns và interface |
| `label`, `country` | Tên gốc và quốc gia thực đo được |
| `key_fingerprint` | Hash của public key phía client, để phát hiện config dùng chung key |
| `status` | `unknown`, `healthy`, `cooldown`, `disabled` |
| `last_exit_ip`, `last_ok_at`, `latency_ms` | Kết quả lần kiểm tra gần nhất |
| `fail_count`, `cooldown_until` | Phục vụ loại tạm thời |
| `leased_by`, `last_used_at` | Danh tính đang giữ, lần dùng gần nhất |

Quy tắc:

- **Một endpoint chỉ cho một danh tính đang chạy.** Lease được ghi trong transaction SQLite, trả lại khi dừng hoặc khi `cleanup` thấy tiến trình đã chết.
- **Key dùng chung:** nhiều config cùng một key thường tính là một thiết bị với nhà cung cấp. Có thiết lập `max_concurrent` cho mỗi key, mặc định 1.
- **Kiểm tra sức khỏe:** tối đa 5 endpoint cùng lúc, mỗi lần dựng netns tạm, thử, rồi xóa. Không quét liên tục cả 200.
- **Cooldown:** 5 phút, 30 phút, 2 giờ, rồi 24 giờ theo số lần lỗi liên tiếp.
- **IP thoát trùng:** nhiều endpoint có thể ra cùng một IP. So theo `last_exit_ip`, không chỉ theo `id`.

Thứ tự chọn endpoint cho danh tính mới:

1. Lọc đúng quốc gia, không bị `disabled`, không trong cooldown, chưa bị lease.
2. Bỏ endpoint có IP thoát đang gắn với danh tính khác, nếu vẫn còn lựa chọn.
3. Lấy nhóm 10 endpoint lâu chưa dùng nhất, chọn ngẫu nhiên trong nhóm.

### Danh tính và data-dir

`identity.json` lưu: ID, seed, persona, quốc gia, endpoint, thời gian tạo và lần dùng cuối, version Chromium cuối cùng đã mở.

- **Không tự xóa.** Chỉ `identity delete` mới xóa, và phải xác nhận.
- **Không đổi seed hoặc persona** của danh tính đã có data-dir. Muốn khác thì tạo danh tính mới.
- **Endpoint cố định.** Mở lại thì dùng endpoint cũ. Endpoint chết thì hỏi trước khi thay bằng endpoint cùng quốc gia.
- **Không mở bằng version Chromium cũ hơn** version đã ghi, vì có thể hỏng dữ liệu.
- **Khóa file** để một data-dir không bị mở hai lần.
- **Cookie và keyring:** chọn một kiểu `--password-store` ngay từ đầu và giữ cố định. Đổi giữa chừng có thể làm cookie cũ không giải mã được.
- **Dung lượng:** khi dừng, có thể xóa riêng cache (`Cache`, `Code Cache`, `GPUCache`), không đụng cookie và storage. Cảnh báo khi đĩa trống dưới ngưỡng cấu hình.
- **Sao lưu:** chỉ sao lưu khi browser đã dừng. Bản sao lưu chứa phiên đăng nhập nên cần mã hóa.

### Máy trạng thái khi xoay

```text
RUNNING (danh tính A)
  → STOPPING     đóng browser, chờ thoát hẳn
  → PARKED       giữ data-dir A, xóa netns, trả lease
  → SELECT       mở danh tính B có sẵn (--to) hoặc tạo mới
  → LEASE        giữ endpoint của B
  → NET_UP       dựng tunnel
  → VERIFYING    handshake, IP thoát, DNS, quốc gia
  → RUNNING (danh tính B)

VERIFYING lỗi:
  B mới tạo    → thử endpoint khác, tối đa 3 lần → FAILED
  B đã có sẵn  → dừng và hỏi, không tự đổi IP
```

### Helper chạy root

- Chỉ có các lệnh `import`, `up`, `down`, `status`, `probe`, `exec`. `probe` chạy chương trình kiểm tra DNS và IP thoát trong netns, bằng quyền của user gọi.
- Nhận ID khớp `^[0-9a-f]{8}$`, không nhận đường dẫn. Riêng `import` đọc nội dung config qua stdin.
- Cài dạng setuid root, quyền `4750`, nhóm `custombrowser`. Namespace chỉ được dùng bởi user đã dựng nó.
- Đường dẫn browser nằm trong file cấu hình do root sở hữu.
- `exec` vào netns, hạ quyền về đúng user gọi, rồi mới chạy browser.
- Chỉ giữ biến môi trường trong danh sách cho phép: `DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `HOME`, `TZ`, `LANG`.
- Gọi lệnh bằng mảng tham số, không ghép chuỗi qua shell.

## 10. Kế hoạch theo mốc

Độ lớn tương đối: **S** nhỏ, **M** vừa, **L** lớn, **XL** rất lớn và khó đoán.

### M1. Launcher, mạng và pool endpoint

Không cần build Chromium. Dùng binary fingerprint-chromium 158, chạy trong VM thử nghiệm, chưa đăng nhập tài khoản thật.

- [x] M1.1 Khởi tạo repo Go, lint, unit test, CI (S)
- [x] M1.2 Parse và validate config WireGuard (M)
- [x] M1.3 Helper `import`, `up`, `down`, `status` (M)
- [x] M1.4 Helper `exec` có hạ quyền và lọc biến môi trường (M)
- [x] M1.5 Schema SQLite, `endpoint import` và `list` (M)
- [x] M1.6 Lease và `endpoint check` có giới hạn song song (M)
- [x] M1.7 `identity create`, `list`, `delete`, khóa data-dir (M)
- [x] M1.8 `run`, `stop`, `cleanup` (M)
- [x] M1.9 Kiểm tra handshake, IP thoát, DNS (M)
- [x] M1.10 Test rò rỉ bằng tcpdump (M)

Đã test trong Docker với server WireGuard tự dựng và Chromium của Debian. **Chưa** test với binary fingerprint-chromium 158, nhà cung cấp VPN thật và giao diện đồ họa.

**Nghiệm thu:**

- Import 200 config, file lỗi được báo riêng.
- Hai danh tính chạy song song có hai IP thoát khác nhau.
- Hai tiến trình cùng xin một endpoint thì chỉ một bên được.
- Ngắt tunnel thì trang ngừng tải và tcpdump không thấy lưu lượng của browser trên card vật lý.
- DNS không đi qua `systemd-resolved` của host.
- Kill launcher rồi chạy `cleanup`: không còn netns, interface hay lease thừa, data-dir còn nguyên.
- Config có `PostUp` bị từ chối.

### M2. Fork Chromium

- [ ] M2.1 Build ungoogled-chromium mới nhất, chưa thêm patch (L)
- [ ] M2.2 Script đồng bộ upstream, áp patch, build, đóng gói (M)
- [ ] M2.3 Đưa vào nhóm patch áp sạch, biên dịch từng nhóm (M)
- [ ] M2.4 Port 7 patch bị xung đột (L)
- [ ] M2.5 Review bảo mật toàn bộ patch import, nhất là `006` (M)
- [ ] M2.6 Patch `0001-validate-switches` (S)
- [ ] M2.7 Test ở trang chính, iframe và worker (M)
- [ ] M2.8 Lưu golden fingerprint của version đầu tiên (S)

**Nghiệm thu:**

- Bản build cùng version với ungoogled-chromium stable tại thời điểm đó.
- Đổi seed hoặc persona thì giá trị đổi đúng ở mọi context.
- Cùng seed cho kết quả giống nhau sau khi khởi động lại.
- Không có `--fingerprint` thì giống ungoogled-chromium gốc.
- Không có thuộc tính `fakeShadowRoot`.

### M3. Bản dùng được

- [ ] M3.1 Validate persona và dịch sang cờ (M)
- [ ] M3.2 Bộ persona đầu tiên, khoảng 5–10 máy có thật (M)
- [ ] M3.3 Thuật toán chọn endpoint và cooldown (M)
- [ ] M3.4 `rotate` sang danh tính mới hoặc danh tính cũ (M)
- [ ] M3.5 Quản lý dung lượng, dọn cache, cảnh báo đĩa (S)
- [ ] M3.6 Đóng gói launcher, helper và browser (M)

**Nghiệm thu:**

- `rotate` chuyển trọn seed, persona, data-dir và IP.
- Xoay A → B → A: A còn nguyên cookie, đúng seed và đúng endpoint cũ.
- Danh tính mới không có cookie hoặc storage của danh tính trước.
- Endpoint của danh tính cũ chết thì hệ thống hỏi, không tự đổi IP.
- 200 lần xoay liên tiếp không để lại netns, interface hoặc lease thừa.

### M4. Fingerprint sâu

- [ ] M4.1 Đo từng mục giả lập so với giá trị thật, quyết định bật/tắt (M)
- [ ] M4.2 Patch màn hình và DPR (M)
- [ ] M4.3 Noise theo site cho canvas, audio, client rects (L)
- [ ] M4.4 Kiểm tra WebGL khớp giữa thông số và ảnh render (XL)
- [ ] M4.5 Font theo persona (M)
- [ ] M4.6 Điều khiển qua Playwright/CDP (M)
- [ ] M4.7 So sánh TLS và HTTP/2 với Chrome cùng version (S)

**Nghiệm thu:**

- Không còn mâu thuẫn giữa các bề mặt trong bộ test nội bộ.
- Đọc cùng một canvas hai lần cho cùng kết quả.
- Mỗi mục giả lập được bật đều có số liệu chứng minh.

### M5. Vận hành

- [ ] M5.1 CI theo dõi ungoogled-chromium, thử áp patch, báo xung đột (L)
- [ ] M5.2 So golden fingerprint giữa hai version (M)
- [ ] M5.3 IPv6 đầy đủ (M)
- [ ] M5.4 Log đối chiếu cho pentest (S)
- [ ] M5.5 Sao lưu data-dir có mã hóa (M)
- [ ] M5.6 WebGPU, media devices, speech voices (L)
- [ ] M5.7 Random MAC tùy chọn (S)
- [ ] M5.8 Giao diện quản lý (L)

**Nghiệm thu:** lên một version mới chỉ bằng quy trình ở mục 14, toàn bộ test ở mục 11 đạt và danh tính cũ vẫn mở được.

### Phụ thuộc

```text
M1 ─────────────┐
                ├─► M3 ─► M4 ─► M5
M2 ─────────────┘
```

M1 và M2 làm song song được. Nên làm M5.1 sớm, ngay sau M2, nếu bắt đầu dùng thật hằng ngày.

## 11. Kiểm thử

| Loại | Kiểm tra | Khi nào chạy |
|---|---|---|
| Unit | Parse WireGuard, validate persona, lease, chọn endpoint, máy trạng thái | Mỗi commit |
| Tích hợp mạng | Dựng/xóa netns, ngắt tunnel, crash | Mỗi pull request |
| Danh tính | Xoay A → B → A, khóa data-dir, chặn hạ version | Mỗi pull request |
| Fingerprint | Cùng seed, khác seed, mọi context, so golden | Mỗi bản build |
| Hồi quy | Không có `--fingerprint` thì giống ungoogled-chromium | Mỗi bản build |
| Bên ngoài | CreepJS, BrowserLeaks | Trước mỗi bản phát hành |

Test tự động dùng trang tự host trong `tests/pages/`. Các trang bên ngoài chỉ để tham khảo và so với lần trước, không dùng làm điều kiện đạt/trượt của CI.

Kiểm tra rò rỉ trên card vật lý, thay `eth0`, `ENDPOINT_IP` và `PORT`:

```bash
sudo tcpdump -ni eth0 'not (udp and host ENDPOINT_IP and port PORT)'
```

Chạy trên VM không có dịch vụ khác, vì lưu lượng của host cũng hiện ở đây.

## 12. Bảo mật

- Config WireGuard do root sở hữu, quyền `0600`. Launcher và SQLite không chứa private key.
- Không in private key ra log hoặc thông báo lỗi.
- Data-dir chứa phiên đăng nhập: thư mục `0700`, nên đặt trên phân vùng mã hóa LUKS.
- Không chạy browser bằng root và không tắt sandbox.
- Cổng CDP chỉ mở khi cần, ưu tiên pipe thay vì cổng TCP.
- Không đăng nhập tài khoản quan trọng bằng binary tải sẵn của bên thứ ba.
- Nền ungoogled-chromium tắt Safe Browsing, nên không có cảnh báo trang lừa đảo.
- Log pentest chỉ ghi ID danh tính, IP thoát và thời gian bắt đầu/kết thúc. Không ghi cookie hoặc nội dung trang.

## 13. Rủi ro

| Rủi ro | Mức | Giảm thiểu |
|---|---|---|
| Source fingerprint-chromium ra trễ hoặc ngừng hẳn | Cao | Tự sở hữu bộ patch trên nền ungoogled |
| Chậm vá CVE của Chromium | Cao | Bám ungoogled-chromium, CI thử áp patch |
| Lên version làm đổi fingerprint của danh tính cũ | Cao | So golden fingerprint trước khi phát hành |
| DNS rò qua Unix socket | Cao | `nsswitch.conf` riêng và test bắt buộc |
| Leo thang quyền qua helper | Cao | Lệnh hẹp, chỉ nhận ID, không qua shell |
| WebGL không khớp phần cứng thật | Cao | Mặc định tắt giả GPU |
| Các danh tính bị liên kết do cùng phần cứng | Trung bình | Đo ở M4.1, noise theo site ở M4.3 |
| Data-dir phình to | Trung bình | Dọn cache, cảnh báo đĩa |
| Endpoint của danh tính cũ ngừng hoạt động | Trung bình | Hỏi rồi mới thay, giữ cùng quốc gia |
| IP VPN bị nhận diện | Trung bình | Chấp nhận, đây là giới hạn của endpoint |

## 14. Bảo trì

Khi ungoogled-chromium có version mới:

1. Đọc ghi chú bảo mật của Chrome để xác định độ gấp.
2. Cập nhật `chromium/UPSTREAM` trên nhánh mới.
3. Áp từng patch theo `series`, sửa xung đột ngay tại patch đó.
4. Build và chạy unit, fingerprint, hồi quy, rò rỉ.
5. So golden fingerprint với version trước. Khác biệt phải giải thích được.
6. Sao lưu data-dir trước khi mở bằng version mới, vì không hạ version lại được.
7. Phát hành.

Khi fingerprint-chromium công bố source mới, so với `patches/imported` để lấy bản sửa hữu ích. Không nhập nguyên khối.

Nếu có CVE đang bị khai thác mà chưa port xong, ngừng dùng bản hiện tại với site không tin cậy.

## 15. Việc cần chốt

Đã chốt:

- [x] Fork fingerprint-chromium (bộ patch, trên nền ungoogled-chromium mới)
- [x] Tối đa 200 endpoint WireGuard
- [x] Giữ data-dir

Còn lại:

- [ ] Số danh tính chạy **song song** tối đa
- [ ] 200 config dùng chung một key hay mỗi config một key, và giới hạn thiết bị của nhà cung cấp
- [ ] Distro và version của máy chạy
- [ ] Dùng riêng hay phân phối cho người khác

**Bước đầu tiên:** M1.1, rồi M1.2 và M1.3.