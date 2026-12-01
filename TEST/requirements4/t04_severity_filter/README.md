# TC04. Lọc alert theo ngưỡng severity

## Mục tiêu

1. Mỗi packet vẫn tạo Detection Event cho cả ba rule khớp.
2. Alert dưới `alert.minimum_severity` bị loại. Alert bằng hoặc cao hơn ngưỡng được lưu vào SQLite.
3. Console chỉ hiển thị các alert đã lưu và script kiểm tra thoát mã `0`.

## Tạo đầu vào

TC04 dùng lại [PCAP của TC01](../t01_alert_creation/input.pcap). Hai packet chứa truy vấn DNS loại A cho `example.test.` qua UDP. Để tạo lại PCAP từ thư mục gốc dự án trong môi trường đã cài `requirements.txt`, chạy [script của TC01](../t01_alert_creation/gen_input.py).

```bash
python TEST/requirements4/t01_alert_creation/gen_input.py
```

Ba rule trong [`test.rules`](test.rules) cùng khớp tên DNS nhưng dùng ba priority khác nhau. [`config.yaml`](config.yaml) dùng mapping mặc định, đặt `minimum_severity: HIGH`, bật console và tắt gom nhóm để mỗi detection qua bộ lọc tương ứng với một bản ghi.

| SID | Priority | Severity theo mapping mặc định | Kỳ vọng với ngưỡng `HIGH` |
| --- | --- | --- | --- |
| `4040001` | `3` | `MEDIUM` | Dưới ngưỡng, bị lọc |
| `4040002` | `2` | `HIGH` | Bằng ngưỡng, được giữ |
| `4040003` | `1` | `CRITICAL` | Trên ngưỡng, được giữ |

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t04_severity_filter
PYTHONPATH=. python "$D/check_filter.py" | tee "$D/check_log.txt"
```

[`check_filter.py`](check_filter.py) tạo thư mục tạm mới, chép PCAP, rule và config vào đó rồi chạy lệnh tương đương dưới đây. `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script đếm detection theo `(packet_id, sid)`, đọc SQLite ở chế độ chỉ đọc và đối chiếu alert theo `(sid, timestamp)`. Script còn đối chiếu ID trên console với ID trong SQLite để kiểm tra alert bị lọc cũng vắng trên console. Kết quả được sao chép về thư mục testcase sau khi các phép kiểm tra đạt.

## Kết quả

| SID | Detection Event | Alert trong SQLite | Alert trên console |
| --- | ---: | ---: | ---: |
| `4040001` (`MEDIUM`) | 2 | 0 | 0 |
| `4040002` (`HIGH`) | 2 | 2 | 2 |
| `4040003` (`CRITICAL`) | 2 | 2 | 2 |
| **Tổng** | **6** | **4** | **4** |

Hai packet đều có trạng thái `OK`. Core Engine báo `matches_total=6`, `rule_errors=0`. Script thoát mã `0` và in `TC04 severity filter: PASS`. [Events](events.jsonl) · [Flows](flows.jsonl) · [Detections](detections.jsonl) · [Alerts](alerts.jsonl) · [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt)
