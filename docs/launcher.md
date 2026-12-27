# Launcher

`browserctl` mở mỗi danh tính trong một network namespace riêng, chỉ có đường ra là tunnel WireGuard của danh tính đó. Thiết kế đầy đủ nằm ở mục 7 và 9 của [README_FORK.md](../README_FORK.md).

| Chương trình | Quyền | Việc |
|---|---|---|
| `browserctl` | user thường | Quản lý endpoint, danh tính; mở và dừng browser |
| `browser-nethelper` | setuid root | Giữ config WireGuard, dựng/xóa netns, hạ quyền rồi mở browser |
| `browser-netprobe` | user thường, trong netns | Kiểm tra DNS và IP thoát |

## Chạy bằng Docker

Cần kernel Linux có WireGuard (Colima và Ubuntu đều có) và một browser Linux **cùng kiến trúc CPU** với máy chạy Docker.

```sh
make up BROWSER=/đường-dẫn/thư-mục-chứa-chrome WG=/đường-dẫn/thư-mục-conf
alias bctl='docker exec -it custom-browser browserctl'

bctl endpoint import /wg --country VN
bctl endpoint check --all
bctl identity create --country VN --label work     # in ra ID
bctl run <id> -- --headless --dump-dom https://example.com
bctl cleanup                                       # sau khi launcher bị kill
make down
```

Với Colima, hai thư mục trên phải nằm trong `$HOME`, vì Colima chỉ chia sẻ `$HOME` vào VM. Trên Linux, file `.conf` phải đọc được bởi UID 1000 trong container.

Danh tính và endpoint nằm trong hai Docker volume `custom-browser-data` và `custom-browser-endpoints`, không mất khi `make down`. **Xóa volume là mất cookie và phiên đăng nhập.**

Container cần `NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE` và tắt AppArmor profile mặc định. Quyền này rất rộng, nên chỉ dùng để thử hoặc chạy trong VM riêng.

Để có cửa sổ trên máy Linux dùng X11 (chưa test):

```sh
make up BROWSER=... WG=... DOCKER_ARGS="-e DISPLAY=$DISPLAY -v /tmp/.X11-unix:/tmp/.X11-unix"
```

## Cài trực tiếp trên Linux

Cần `iproute2`, `wireguard-tools`, `util-linux`. Lấy binary từ image (cùng kiến trúc CPU) rồi cài:

```sh
docker build --target build -t custom-browser:build .
c=$(docker create custom-browser:build) && docker cp "$c":/out ./out && docker rm "$c"

sudo groupadd --system custombrowser
sudo usermod -aG custombrowser "$USER"           # đăng nhập lại sau lệnh này
sudo install -m 0755 out/browserctl out/browser-netprobe /usr/local/bin/
sudo install -o root -g custombrowser -m 4750 out/browser-nethelper /usr/local/bin/
sudo install -D -m 0644 docker/helper.json /etc/custom-browser/helper.json
```

Sửa `browser` trong `/etc/custom-browser/helper.json` thành đường dẫn tuyệt đối tới Chromium. File này phải do root sở hữu.

## Cấu hình

`~/.config/custom-browser/config.json`, mọi trường đều tùy chọn:

| Trường | Mặc định | Ý nghĩa |
|---|---|---|
| `exit_ip_url` | `https://api.ipify.org` | Dịch vụ trả về IPv4 dạng text |
| `dns_check_name` | `example.com` | Tên miền dùng để thử DNS của tunnel |
| `max_concurrent_per_key` | `1` | Số tunnel chạy cùng lúc cho mỗi WireGuard key |
| `check_parallelism` | `5` | Số endpoint kiểm tra cùng lúc, tối đa 5 |
| `helper_path` | `/usr/local/bin/browser-nethelper` | Đường dẫn helper |

> `exit_ip_url` được gọi **cả qua tunnel lẫn trực tiếp từ IP thật**, để chắc chắn hai IP khác nhau. Dịch vụ đó vì vậy thấy cả hai IP gần như cùng lúc. Nếu điều này quan trọng, hãy trỏ tới server của bạn.

## Hành vi cần biết

- Kiểm tra nào trượt (handshake, DNS, IP thoát, version cũ hơn) thì browser không được mở.
- Launcher bị kill thì browser vẫn chạy trong tunnel. `cleanup` sẽ đóng browser đó và xóa netns, không đụng data-dir.
- Endpoint đã gắn với danh tính thì không được cấp cho danh tính khác.
- Host đang chạy `nscd` thì helper từ chối dựng tunnel, vì DNS có thể đi ra ngoài qua socket của nó.
- `--password-store=basic` được cố định khi tạo danh tính. Cookie vì vậy không được keyring bảo vệ, nên đặt data-dir trên phân vùng mã hóa.
- Quốc gia lấy theo `--country` lúc import, chưa đối chiếu với IP thoát (M3).

## Kiểm thử

```sh
make test          # unit test
make lint
make integration   # WireGuard và netns thật trong một container
make smoke         # thêm Chromium thật, có sandbox
make check         # tất cả
```
