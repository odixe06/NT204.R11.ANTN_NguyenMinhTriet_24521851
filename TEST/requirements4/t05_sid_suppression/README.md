# TC05. Lọc alert theo SID

## Mục tiêu

1. Cả hai rule vẫn sinh Detection Event khi khớp packet.
2. SID trong `alert.suppressed_sids` không tạo bản ghi trong SQLite dù đạt ngưỡng severity.
3. SID còn lại được lưu, console hiển thị đúng các alert đã lưu và script kiểm tra thoát mã `0`.

## Tạo đầu vào

TC05 dùng lại [PCAP của TC01](../t01_alert_creation/input.pcap), gồm hai truy vấn DNS loại A cho `example.test.` qua UDP. Tạo lại đầu vào bằng [script của TC01](../t01_alert_creation/gen_input.py) từ thư mục gốc dự án, trong môi trường đã cài `requirements.txt`.

```bash
python TEST/requirements4/t01_alert_creation/gen_input.py
```

Hai rule trong [`test.rules`](test.rules) khớp cùng truy vấn và đều có `priority:2`, tương ứng severity `HIGH` theo mapping mặc định. [`config.yaml`](config.yaml) đặt ngưỡng `HIGH`, tắt gom nhóm, bật console và chỉ đưa SID `4050001` vào `suppressed_sids`. Cả hai rule đạt ngưỡng severity, nên khác biệt cần kiểm tra là cấu hình suppression.

## Chạy IDS và kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t05_sid_suppression
PYTHONPATH=. python "$D/check_suppression.py" | tee "$D/check_log.txt"
```

[`check_suppression.py`](check_suppression.py) chép PCAP, rule và config vào thư mục tạm mới rồi chạy lệnh tương đương dưới đây. `$REPO` là đường dẫn tuyệt đối đến thư mục gốc dự án.

```bash
python "$REPO/main.py" --pcap input.pcap --config config.yaml \
  --output events.jsonl --flow-output flows.jsonl \
  --detection-output detections.jsonl --log-file run_log.txt
```

Script đếm detection theo `(packet_id, sid)` và xác nhận tất cả đều có priority `2`. Sau đó, script mở SQLite ở chế độ chỉ đọc, đối chiếu SID và timestamp trong kho với detection tương ứng, rồi so sánh ID và SID trên console với các hàng đã lưu. Script xuất `alerts.jsonl` cùng các file đầu ra sau khi kiểm tra thành công.

## Kết quả

| SID | Severity | Detection Event | Alert trong SQLite | Alert trên console |
| --- | --- | ---: | ---: | ---: |
| `4050001` (bị suppression) | `HIGH` | 2 | 0 | 0 |
| `4050002` (được giữ) | `HIGH` | 2 | 2 | 2 |
| **Tổng** | | **4** | **2** | **2** |

Hai packet đều có trạng thái `OK`. Core Engine báo `matches_total=4`, `rule_errors=0`. Script thoát mã `0` và in `TC05 SID suppression: PASS`. [Events](events.jsonl) · [Flows](flows.jsonl) · [Detections](detections.jsonl) · [Alerts](alerts.jsonl) · [Log IDS](run_log.txt) · [Log kiểm tra](check_log.txt)
