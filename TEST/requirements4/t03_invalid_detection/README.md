# TC03. Từ chối Detection Event thiếu trường

## Mục tiêu

1. Alert Manager trả trạng thái `rejected` và lý do rõ ràng khi Detection Event thiếu `src_ip`.
2. Event bị từ chối không tạo Alert Object hoặc bản ghi SQLite.
3. Cùng một Alert Manager vẫn xử lý event hợp lệ tiếp theo và lưu đúng một alert. Script kiểm tra thoát mã `0`.

## Tạo đầu vào

Ca này đưa Detection Event vào Alert Manager trực tiếp để kiểm tra ranh giới giữa hai module, tương tự các testcase dựng `Event` giả ở bài 2. [`gen_input.py`](gen_input.py) ghi hai event vào [`input.jsonl`](input.jsonl) theo thứ tự dưới đây. Cả hai cùng SID `4030001`, giao thức UDP và cùng thông tin đích.

| Packet ID | Timestamp | IP nguồn | Kết quả mong đợi |
| --- | --- | --- | --- |
| `1` | `1794700800.0` | Key `src_ip` bị bỏ khỏi JSON | `rejected`, lý do `src_ip: expected an IP address` |
| `2` | `1794700800.5` | `192.0.2.1` | `stored`, tạo một alert |

Khi script dựng lại `DetectionEvent` từ dòng đầu, `src_ip` nhận giá trị mặc định `None`. Đây là trường bắt buộc tại Alert Manager. Để tạo lại fixture, chạy lệnh sau từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t03_invalid_detection
PYTHONPATH=. python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t03_invalid_detection
PYTHONPATH=. python "$D/check_validation.py" | tee "$D/check_log.txt"
```

[`check_validation.py`](check_validation.py) tạo SQLite trong một thư mục tạm và gọi `AlertManager.process()` cho hai event theo thứ tự. Script kiểm tra kho rỗng ngay sau event đầu. Sau event thứ hai, script đóng kho, mở lại ở chế độ chỉ đọc và đối chiếu bản ghi duy nhất với kết quả `stored` trước khi xuất sang `alerts.jsonl`.

## Kết quả

| Tiêu chí | Kết quả thực tế | Bằng chứng |
| --- | --- | --- |
| Event thiếu trường có trạng thái và lý do | Packet 1 trả `rejected`, lý do `src_ip: expected an IP address` | [Log kiểm tra](check_log.txt) |
| Event bị từ chối không tạo bản ghi | SQLite có 0 alert sau packet 1 | [Log kiểm tra](check_log.txt) |
| Event hợp lệ tiếp theo được xử lý | Packet 2 trả `stored`. Mở lại SQLite thấy đúng một alert với IP nguồn `192.0.2.1`, timestamp `1794700800.5` và `count=1` | [Alerts](alerts.jsonl) |
| Script hoàn tất | Mã thoát `0` và dòng cuối `TC03 invalid detection: PASS` | [Log kiểm tra](check_log.txt) |
