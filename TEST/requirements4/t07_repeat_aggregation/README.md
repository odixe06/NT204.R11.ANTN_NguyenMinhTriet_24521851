# TC07. Gom detection lặp trong cửa sổ

## Mục tiêu

1. Hai detection cùng khóa `(sid, src_ip, dst_ip)` và nằm trong cùng cửa sổ tạo một hàng alert trong SQLite.
2. Detection thứ hai cập nhật cùng `alert_id`, tăng `count` từ 1 lên 2 và cập nhật `last_seen`.
3. `timestamp` và `first_seen` của nhóm giữ mốc detection đầu tiên. Script kiểm tra thoát mã `0`.

## Tạo đầu vào

TC07 dùng lại [PCAP của TC01](../t01_alert_creation/input.pcap). Hai truy vấn DNS loại A cho `example.test.` đi từ `192.0.2.1:53000` đến `198.51.100.53:53` qua UDP, cách nhau `0,5` giây. Tạo lại PCAP bằng [script của TC01](../t01_alert_creation/gen_input.py) từ thư mục gốc dự án, trong môi trường đã cài `requirements.txt`.

```bash
python TEST/requirements4/t01_alert_creation/gen_input.py
```

[`test.rules`](test.rules) chứa một rule UDP cho SID `4070001`. [`config.yaml`](config.yaml) bật gom nhóm với `window_seconds: 5` và bật xuất alert ra console. Vì hai detection có cùng khóa và cách nhau ít hơn 5 giây, detection thứ hai phải cập nhật alert đã tạo từ detection thứ nhất.

| Packet | Timestamp | Khóa `(sid, src_ip, dst_ip)` | Kỳ vọng |
| --- | --- | --- | --- |
| `1` | `1794700800.0` | `(4070001, 192.0.2.1, 198.51.100.53)` | Tạo nhóm với `count=1` |
| `2` | `1794700800.5` | `(4070001, 192.0.2.1, 198.51.100.53)` | Cập nhật nhóm cũ thành `count=2` |

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t07_repeat_aggregation
PYTHONPATH=. python "$D/check_aggregation.py" | tee "$D/check_log.txt"
```

[`check_aggregation.py`](check_aggregation.py) chép PCAP, rule và config vào thư mục tạm mới rồi chạy lệnh tương đương dưới đây. `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script xác nhận hai detection có cùng khóa và nằm trong cửa sổ. Sau đó, script mở SQLite ở chế độ chỉ đọc để kiểm tra hàng cuối cùng. Hai dòng console ghi trạng thái nhóm sau từng lần xử lý, dùng để đối chiếu ID trước và sau khi cập nhật. Script xuất hàng SQLite ra `alerts.jsonl` sau khi toàn bộ phép đối chiếu đạt.

## Kết quả

| Tiêu chí | Kết quả thực tế | Bằng chứng |
| --- | --- | --- |
| Cùng khóa và cùng cửa sổ | Hai detection của SID `4070001` cách nhau `0,5` giây | [Detections](detections.jsonl) |
| SQLite lưu đúng một nhóm | Một hàng alert với `count=2` | [Alerts](alerts.jsonl) |
| Thời gian nhóm đúng | `timestamp` và `first_seen` là `1794700800.0`, `last_seen` là `1794700800.5` | [Alerts](alerts.jsonl) |
| Giữ cùng ID | Hai dòng console có cùng `alert_id`, lần lượt hiển thị `count=1` và `count=2` | [Log kiểm tra](check_log.txt) |
| Lượt chạy thành công | CLI và script thoát mã `0`. Core Engine báo `matches_total=2`, `rule_errors=0` | [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt) |

Hai packet đều `OK` và thuộc cùng một flow UDP/DNS. [Events](events.jsonl) · [Flow](flows.jsonl)
