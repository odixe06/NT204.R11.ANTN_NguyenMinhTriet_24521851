# TC02. Ánh xạ priority sang severity

## Mục tiêu

1. Alert lấy severity từ `alert.priority_map` cho priority đã khai báo.
2. Alert dùng `alert.fallback_severity` khi priority ngoài mapping hoặc khi detection có `priority: null`.
3. Mỗi detection tạo đúng một alert với severity mong đợi. Script kiểm tra thoát mã `0`.

## Tạo đầu vào

TC02 dùng lại [PCAP của TC01](../t01_alert_creation/input.pcap). PCAP gồm hai truy vấn DNS loại A cho `example.test.` từ `192.0.2.1:53000` đến `198.51.100.53:53` qua UDP. Để tạo lại PCAP bằng [script của TC01](../t01_alert_creation/gen_input.py), chạy từ thư mục gốc dự án trong môi trường đã cài `requirements.txt`.

```bash
python TEST/requirements4/t01_alert_creation/gen_input.py
```

Năm rule trong [`test.rules`](test.rules) cùng khớp tên DNS trong payload. Mỗi rule có SID riêng. Rule cho SID `4020005` bỏ option `priority` để Core Engine sinh `priority: null`.

[`config.yaml`](config.yaml) bật Alert và tắt gom nhóm. Phần cấu hình dùng để kiểm tra ánh xạ như sau.

```yaml
alert:
  priority_map:
    1: MEDIUM
    2: CRITICAL
    7: LOW
  fallback_severity: HIGH
```

Priority `3` có trong mapping tích hợp của hệ thống, nhưng vắng trong mapping tùy chỉnh của TC02. Ca này xác nhận kết quả lấy từ `fallback_severity`, đúng với quy ước mapping tùy chỉnh thay thế mapping tích hợp.

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t02_severity_mapping
PYTHONPATH=. python "$D/check_severity.py" | tee "$D/check_log.txt"
```

[`check_severity.py`](check_severity.py) chép PCAP, bộ rule và cấu hình vào một thư mục tạm mới. Script chạy lệnh tương đương sau từ thư mục tạm, với `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script kiểm tra cả năm SID đều xuất hiện trong detection của mỗi packet. Sau đó, script đọc SQLite ở chế độ chỉ đọc và ghép từng alert với detection theo cặp `(sid, timestamp)`. Script đối chiếu priority thực tế, severity đã lưu và `count=1`, rồi xuất kết quả ra `alerts.jsonl`. Thư mục tạm được dọn sau mỗi lượt chạy để kết quả mới không bị nối vào dữ liệu cũ.

## Kết quả

| SID | Priority trong Detection Event | Nguồn ánh xạ | Severity mong đợi | Thực tế |
| --- | --- | --- | --- | --- |
| `4020001` | `1` | Mapping tùy chỉnh | `MEDIUM` | 2 alert `MEDIUM` |
| `4020002` | `2` | Mapping tùy chỉnh | `CRITICAL` | 2 alert `CRITICAL` |
| `4020003` | `7` | Mapping tùy chỉnh | `LOW` | 2 alert `LOW` |
| `4020004` | `3` | Fallback cho priority ngoài mapping | `HIGH` | 2 alert `HIGH` |
| `4020005` | `null` | Fallback cho priority thiếu | `HIGH` | 2 alert `HIGH` |

Lượt chạy có hai packet `OK`, mười detection và mười alert. Core Engine báo `rule_errors=0` và script kết thúc với `TC02 severity mapping: PASS`. [Events](events.jsonl) · [Flows](flows.jsonl) · [Detections](detections.jsonl) · [Alerts](alerts.jsonl) · [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt)
