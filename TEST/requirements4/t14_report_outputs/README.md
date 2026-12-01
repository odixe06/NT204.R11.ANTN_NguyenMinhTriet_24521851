# TC14. Xuất báo cáo text và JSON

## Mục tiêu

Chạy `main.py report` trên cùng một kho SQLite để kiểm tra bản text trên stdout và bản JSON ghi bằng `--output`. Cả hai định dạng phải thể hiện cùng khoảng thời gian, tổng số alert, tổng `count` và đủ tám nhóm thống kê. Khoảng không có alert vẫn trả về báo cáo hợp lệ ở cả hai định dạng.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo bốn nhóm alert trong [`input.jsonl`](input.jsonl). Các mốc dưới đây đều thuộc ngày `2026-11-15` theo UTC. Bảng ghi phần cuối của IP nguồn `192.0.2.x` và IP đích `198.51.100.x`.

| Nhóm | `first_seen` UTC | SID | Severity | Classtype | Đuôi IP nguồn | Đuôi IP đích | Transport / Application | `count` |
| --- | --- | ---: | --- | --- | ---: | ---: | --- | ---: |
| 1 | `00:00:00` | 4140002 | `HIGH` | `misc-activity` | 14 | 53 | `UDP` / `DNS` | 4 |
| 2 | `00:58:20` | 4140001 | `MEDIUM` | `policy-violation` | 15 | 80 | `TCP` / `HTTP` | 1 |
| 3 | `01:00:00` | 4140002 | `HIGH` | `misc-activity` | 14 | 53 | `UDP` / `DNS` | 2 |
| 4 | `02:00:00` | 4140003 | `LOW` | `attempted-recon` | 16 | 22 | `TCP` / `SSH` | 1 |

Tạo lại dữ liệu từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t14_report_outputs
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t14_report_outputs
PYTHONPATH=. python "$D/check_reports.py" | tee "$D/check_log.txt"
```

[`check_reports.py`](check_reports.py) lưu đầu vào vào SQLite tạm và tạo YAML trỏ đến kho đó. Script gọi CLI hai lần cho mỗi khoảng, lần lượt với `--format text` và `--format json --output FILE`. JSON được so sánh với số liệu tính trước từ bảng đầu vào. Script đọc lại báo cáo text để đối chiếu tiêu đề, khoảng thời gian UTC, hai tổng và từng mục thống kê với JSON đã kiểm tra.

Khoảng có dữ liệu dùng `--from 2026-11-15T07:00:00+07:00 --to 2026-11-15T02:00:00Z`. Sau khi chuẩn hóa về UTC, nhóm 1 nằm đúng biên đầu và nhóm 4 nằm đúng biên cuối. Khoảng `[03:00, 04:00)` UTC dùng cùng kho và không có nhóm alert nào.

## Kết quả

| Khoảng UTC | Số nhóm | Tổng `count` | Số nhóm theo giờ | Báo cáo |
| --- | ---: | ---: | --- | --- |
| `[00:00, 02:00)` | 3 | 7 | `00:00` có 2, `01:00` có 1 | [Text](populated_report.txt) · [JSON](populated_report.json) |
| `[03:00, 04:00)` | 0 | 0 | Rỗng | [Text](empty_report.txt) · [JSON](empty_report.json) |

Ở khoảng rỗng, JSON giữ đủ bốn mức severity với số đếm 0. Các mục thống kê còn lại hiển thị `No data` trong text và có danh sách hoặc đối tượng rỗng tương ứng trong JSON. Cả hai kịch bản đều đạt. [Log kiểm tra](check_log.txt)
