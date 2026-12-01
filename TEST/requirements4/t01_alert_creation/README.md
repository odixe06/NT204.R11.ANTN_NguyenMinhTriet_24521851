# TC01. Tạo alert từ Detection Event hợp lệ

## Mục tiêu

1. Core Engine tạo một `DetectionEvent` cho mỗi packet khớp rule.
2. Mỗi detection hợp lệ tạo một `Alert` có đủ trường và được lưu vào SQLite.
3. Hai alert có `alert_id` khác nhau dù cùng SID, địa chỉ hai đầu và `flow_id`.
4. Alert mới có `count = 1` và `first_seen = last_seen = timestamp` của detection.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) dùng Scapy để tạo trực tiếp [`input.pcap`](input.pcap). Hai packet là truy vấn DNS loại A cho `example.test.`, đi từ `192.0.2.1:53000` đến `198.51.100.53:53` qua UDP. Hai timestamp cố định là `2026-11-15T00:00:00Z` và `2026-11-15T00:00:00.500Z`. Truy vấn được ghi vào PCAP cục bộ nên có thể tạo lại đầu vào mà không cần quyền root hoặc server DNS.

Từ thư mục gốc dự án, trong môi trường Python đã cài `requirements.txt`, chạy lệnh sau.

```bash
D=TEST/requirements4/t01_alert_creation
python "$D/gen_input.py"
```

[`test.rules`](test.rules) chứa một rule UDP khớp tên DNS trong payload. Rule có SID `4010001`, message `TC01 DNS query alert`, `classtype:misc-activity` và `priority:2`. [`config.yaml`](config.yaml) bật Alert và console output, tắt aggregation để hai detection cùng khóa vẫn tạo hai alert riêng.

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t01_alert_creation
PYTHONPATH=. python "$D/check_alerts.py" | tee "$D/check_log.txt"
```

[`check_alerts.py`](check_alerts.py) chép PCAP, file rule và config vào một thư mục tạm mới cho mỗi lần chạy. Trong thư mục đó, script chạy lệnh tương đương dưới đây, với `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script mở `alerts.sqlite3` ở chế độ chỉ đọc, đối chiếu từng alert với detection tương ứng và kiểm tra ID trên console. Sau khi các phép đối chiếu đạt, script xuất các hàng SQLite sang `alerts.jsonl` và chép output về thư mục testcase. File SQLite nằm trong thư mục tạm của lượt chạy. UUID được sinh mới ở mỗi lượt, nên kiểm tra tính duy nhất và sự nhất quán giữa SQLite với console ngay trong lượt đó.

Có thể xem đầy đủ các trường đã lưu bằng lệnh sau.

```bash
python -m json.tool --json-lines "$D/alerts.jsonl"
```

## Kết quả

| Tiêu chí | Kết quả thực tế | Bằng chứng |
| --- | --- | --- |
| Packet hợp lệ sinh detection | Hai packet `OK`, hai Detection Event của SID `4010001` | [Events](events.jsonl) · [Detections](detections.jsonl) |
| Hai alert có đầy đủ dữ liệu | Cùng source/destination và `flow_id`, protocol `UDP`, application protocol `DNS`, severity `HIGH` | [Alerts](alerts.jsonl) · [Flow](flows.jsonl) |
| Alert mới khởi tạo đúng | Mỗi alert có `count=1`, ba trường thời gian trùng timestamp của detection tương ứng | [Alerts](alerts.jsonl) |
| ID duy nhất | Hai UUID v4 khác nhau và khớp với ID hiện trên console | [Log kiểm tra](check_log.txt) |
| Lượt chạy thành công | CLI và script kiểm tra thoát mã `0`. Core Engine báo `matches_total=2` và `rule_errors=0` | [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt) |
