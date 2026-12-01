# TC08. Tạo nhóm mới khi cửa sổ gom alert hết hạn

## Mục tiêu

1. Detection lặp trước khi cửa sổ kết thúc cập nhật cùng `alert_id`.
2. Detection đúng tại `first_seen + window_seconds` tạo nhóm mới, kể cả khi nhóm cũ vừa cập nhật `last_seen`.
3. Detection đến sau khi cửa sổ tiếp theo kết thúc cũng tạo nhóm mới. Script kiểm tra xác nhận số nhóm, `count` và các mốc thời gian.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo [`input.pcap`](input.pcap) với bốn truy vấn DNS loại A cho `example.test.` qua UDP từ `192.0.2.1:53000` đến `198.51.100.53:53`. Mốc bắt đầu là `2026-11-15T00:00:00Z`. Các packet chỉ khác nhau về timestamp và ID trong header.

| Packet | Giây tính từ mốc đầu | Vị trí so với cửa sổ | Kỳ vọng |
| --- | ---: | --- | --- |
| `1` | `0` | Mở cửa sổ `[0, 5)` | Tạo nhóm A, `count=1` |
| `2` | `4` | Trong cửa sổ A | Cập nhật nhóm A, `count=2` |
| `3` | `5` | Đúng biên cuối của A | Tạo nhóm B, mở cửa sổ `[5, 10)` |
| `4` | `11` | Sau khi B hết hạn | Tạo nhóm C, mở cửa sổ `[11, 16)` |

Tạo lại PCAP từ thư mục gốc dự án trong môi trường đã cài `requirements.txt`.

```bash
D=TEST/requirements4/t08_aggregation_expiry
python "$D/gen_input.py"
```

Cả bốn truy vấn khớp SID `4080001` trong [`test.rules`](test.rules), cùng khóa `(4080001, 192.0.2.1, 198.51.100.53)`. [`config.yaml`](config.yaml) bật gom nhóm với `window_seconds: 5` và bật console. Packet 2 chỉ cập nhật `last_seen`, nên cửa sổ của A vẫn kết thúc ở giây thứ 5 tính từ lúc tạo nhóm.

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t08_aggregation_expiry
PYTHONPATH=. python "$D/check_expiry.py" | tee "$D/check_log.txt"
```

[`check_expiry.py`](check_expiry.py) chép PCAP, rule và config vào thư mục tạm mới rồi chạy lệnh tương đương dưới đây. `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script xác nhận bốn detection có chung khóa và `flow_id`, rồi đọc SQLite ở chế độ chỉ đọc để kiểm tra ba nhóm. Script đối chiếu thứ tự `alert_id` trên console theo mẫu A, A, B, C trước khi xuất `alerts.jsonl` và sao chép các file đầu ra.

## Kết quả

| Nhóm | Packet được tính | `first_seen` | `last_seen` | `count` |
| --- | --- | --- | --- | ---: |
| A | `1, 2` | `1794700800.0` | `1794700804.0` | 2 |
| B | `3` | `1794700805.0` | `1794700805.0` | 1 |
| C | `4` | `1794700811.0` | `1794700811.0` | 1 |

Bốn packet đều `OK`, tạo bốn detection cùng flow và ba nhóm SQLite có ID riêng. Core Engine báo `rule_errors=0`. Script thoát mã `0` và in `TC08 aggregation expiry: PASS`. [Events](events.jsonl) · [Flow](flows.jsonl) · [Detections](detections.jsonl) · [Alerts](alerts.jsonl) · [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt)
