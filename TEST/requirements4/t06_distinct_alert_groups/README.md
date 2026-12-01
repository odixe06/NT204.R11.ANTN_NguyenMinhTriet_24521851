# TC06. Tách nhóm alert khi khóa gom khác nhau

## Mục tiêu

1. Hai packet cùng khớp một SID, cùng IP đích và xuất hiện trong một cửa sổ gom nhóm.
2. IP nguồn khác nhau tạo hai khóa `(sid, src_ip, dst_ip)` khác nhau. SQLite lưu hai nhóm với hai `alert_id` riêng.
3. Mỗi nhóm có `count=1` và các trường thời gian trùng timestamp của detection tương ứng. Script kiểm tra thoát mã `0`.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) dùng Scapy tạo [`input.pcap`](input.pcap) gồm hai truy vấn DNS loại A cho `example.test.`. Hai packet có cùng giao thức UDP và cùng port nguồn `53000`, đi đến `198.51.100.53:53`.

| Packet | IP nguồn | Timestamp UTC | SID kỳ vọng |
| --- | --- | --- | --- |
| `1` | `192.0.2.1` | `2026-11-15T00:00:00Z` | `4060001` |
| `2` | `192.0.2.2` | `2026-11-15T00:00:00.500Z` | `4060001` |

Tạo lại PCAP từ thư mục gốc dự án trong môi trường đã cài `requirements.txt`.

```bash
D=TEST/requirements4/t06_distinct_alert_groups
python "$D/gen_input.py"
```

[`test.rules`](test.rules) dùng `any` cho IP nguồn để cả hai truy vấn khớp cùng rule. [`config.yaml`](config.yaml) bật Alert, bật gom nhóm với `window_seconds: 5` và bật console. Khoảng cách giữa hai packet là `0,5` giây, nên thời gian chưa vượt cửa sổ của nhóm đầu khi packet thứ hai đến.

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t06_distinct_alert_groups
PYTHONPATH=. python "$D/check_groups.py" | tee "$D/check_log.txt"
```

[`check_groups.py`](check_groups.py) chép PCAP, rule và config vào thư mục tạm mới rồi chạy lệnh tương đương dưới đây. `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script kiểm tra khóa và timestamp của hai detection, sau đó mở SQLite ở chế độ chỉ đọc để đối chiếu hai nhóm. Sau khi xác nhận mỗi nhóm có ID riêng, `count=1` và đúng timestamp, script đối chiếu ID trên console rồi xuất `alerts.jsonl` cùng các file đầu ra về thư mục testcase.

## Kết quả

| Khóa `(sid, src_ip, dst_ip)` | Số nhóm | `count` | `first_seen` và `last_seen` |
| --- | ---: | ---: | --- |
| `(4060001, 192.0.2.1, 198.51.100.53)` | 1 | 1 | `1794700800.0` |
| `(4060001, 192.0.2.2, 198.51.100.53)` | 1 | 1 | `1794700800.5` |

Hai packet đều `OK`, tạo hai detection và hai nhóm SQLite. Hai ID trong SQLite khớp với hai dòng alert trên console. Script thoát mã `0` và in `TC06 distinct alert groups: PASS`. [Events](events.jsonl) · [Flows](flows.jsonl) · [Detections](detections.jsonl) · [Alerts](alerts.jsonl) · [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt)
