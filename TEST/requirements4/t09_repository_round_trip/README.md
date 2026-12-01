# TC09. Lưu và đọc lại alert từ SQLite

## Mục tiêu

1. `AlertRepository.save()` lưu bền vững mọi trường của `Alert`.
2. Sau khi đóng kết nối ghi và mở lại database ở chế độ chỉ đọc, `get(alert_id)` đọc đúng bản ghi theo ID.
3. Giá trị tùy chọn `null`, timestamp và thông tin gom nhóm vẫn giữ nguyên. Script kiểm tra thoát mã `0`.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) ghi hai bản ghi Alert với ID cố định vào [`input.jsonl`](input.jsonl). Ca này kiểm tra Alert Repository trực tiếp, nên đầu vào là Alert Object đã có đủ dữ liệu để lưu.

| Alert ID | SID | Dữ liệu kiểm tra |
| --- | --- | --- |
| `09000000-0000-4000-8000-000000000001` | `4090001` | Đủ 16 trường, gồm hai port, giao thức ứng dụng `DNS`, `flow_id`, `classtype`, `count=3` và `last_seen` lớn hơn `first_seen` |
| `09000000-0000-4000-8000-000000000002` | `4090002` | `count=1`, năm trường tùy chọn `src_port`, `dst_port`, `application_protocol`, `flow_id` và `classtype` có giá trị `null` |

Tạo lại fixture từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t09_repository_round_trip
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t09_repository_round_trip
PYTHONPATH=. python "$D/check_repository.py" | tee "$D/check_log.txt"
```

[`check_repository.py`](check_repository.py) dựng hai `Alert` từ fixture, lưu chúng vào SQLite trong một thư mục tạm rồi đóng kết nối. Script mở lại cùng file ở chế độ chỉ đọc, lấy từng alert theo ID và so sánh toàn bộ trường với đầu vào. Sau khi đối chiếu thành công, script xuất các bản ghi đọc lại ra `alerts.jsonl`. Có thể kiểm tra hai file bằng lệnh sau.

```bash
diff -u "$D/input.jsonl" "$D/alerts.jsonl"
```

## Kết quả

| Tiêu chí | Kết quả thực tế | Bằng chứng |
| --- | --- | --- |
| Lưu và đọc theo ID qua hai kết nối | Đọc lại đúng cả hai alert sau khi đóng kết nối ghi | [Log kiểm tra](check_log.txt) |
| Giữ đủ các trường | Cả 16 trường của mỗi bản ghi trùng đầu vào, gồm `count=3` và `last_seen=1794700801.5` của alert đầu tiên | [Đầu vào](input.jsonl) · [Alerts đọc lại](alerts.jsonl) |
| Giữ các giá trị tùy chọn | Cả năm trường tùy chọn của alert thứ hai vẫn là `null` | [Alerts đọc lại](alerts.jsonl) |
| Script hoàn tất | Mã thoát `0` và dòng cuối `TC09 repository round trip: PASS` | [Log kiểm tra](check_log.txt) |
